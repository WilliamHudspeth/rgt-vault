package actions

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
)

// outReq is a fully validated outbound request minus the Authorization header.
type outReq struct {
	method  string
	url     string
	headers map[string]string
	body    []byte
}

// endpoint is one HTTP-capable action's guard and client.
type endpoint struct {
	name   string
	guard  *netguard.Guard
	client *http.Client
}

// bearer validates the secret as a bearer token and returns the header value.
// The error never includes the secret.
func bearer(secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", execErr("The leased secret is empty and cannot be used as a bearer token.")
	}
	if len(secret) < minScrubSecret {
		return "", execErr("The leased secret is too short to be sent by an action that returns the response: its reflection could not be scrubbed safely (minimum %d bytes).", minScrubSecret)
	}
	if len(secret) > maxScrubSecret {
		return "", execErr("The leased secret is too long to be used as a bearer token (maximum %d bytes).", maxScrubSecret)
	}
	if !utf8.Valid(secret) {
		return "", execErr("The leased secret is not valid UTF-8 and cannot be used as a bearer token.")
	}
	for _, c := range secret {
		if c < 0x20 || c >= 0x7f {
			return "", execErr("The leased secret contains characters that cannot be sent in an HTTP header.")
		}
	}
	return "Bearer " + string(secret), nil
}

// redact returns scheme://host[:port] only: paths and queries routinely carry
// tokens (Telegram-style /bot<token>/, ?api_key=) and must not reach errors
// or logs.
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<url>"
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

// send runs one validated request and shapes the Python-compatible result.
//
// RGT-542: the result and any error are scrubbed of the leased secret (see
// scrub.go), so an upstream that reflects the Authorization header, or puts
// the token in a redirect host, cannot hand the credential to the agent.
func (e *endpoint) send(ctx context.Context, cfg *Config, log *slog.Logger, r *outReq, secret []byte) (map[string]any, error) {
	auth, err := bearer(secret)
	if err != nil {
		return nil, err
	}
	sc := newScrubber(secret)
	ctx = withScrubber(ctx, sc)
	out, err := e.do(ctx, cfg, log, r, secret, auth, sc)
	if err != nil {
		var hit bool
		if err, hit = sc.scrubErr(err); hit {
			markRedacted(ctx)
		}
		return nil, err
	}
	return out, nil
}

func (e *endpoint) do(ctx context.Context, cfg *Config, log *slog.Logger, r *outReq, secret []byte, auth string, sc *scrubber) (map[string]any, error) {
	var err error
	u, err := e.guard.CheckURL(r.url)
	if err != nil {
		return nil, e.mapErr(r, err, false)
	}
	// RGT-523: the destination check runs on the URL the request is built
	// from, before any DNS lookup or dial; the returned context carries the
	// same decision to the dialer and the redirect check (backstops).
	if cfg.isOwnAddress(u.Hostname(), portNum(u)) {
		return nil, errOwnAddress
	}
	ctx = netguard.WithHostCheck(ctx, ownCheck{cfg})
	ctx, err = cfg.authorizeDestination(ctx, e.name, u)
	if err != nil {
		return nil, err
	}
	if int64(len(r.body)) > cfg.MaxRequestBytes {
		return nil, rejectErr("Request body exceeds %d bytes.", cfg.MaxRequestBytes)
	}
	var body io.Reader
	if r.method == http.MethodPost {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u.String(), body)
	if err != nil {
		return nil, execErr("Upstream %s %s failed.", r.method, redact(r.url))
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Authorization", auth)
	// RGT-542: the client does not decompress, and a compressed reflection
	// cannot be scrubbed: ask for the identity encoding (the caller cannot
	// override it) and withhold a body that comes back encoded anyway.
	req.Header.Set("Accept-Encoding", "identity")
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "rgt-vault")
	}

	// RGT-537: note whether any request (the first or a redirect hop) was
	// written. A guard refusal after that is not "refused before anything was
	// sent": it must not be reported as a client error the caller may retry.
	var wrote atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	})
	req = req.WithContext(ctx)

	resp, err := e.client.Do(req)
	if err != nil {
		sent := wrote.Load() || resp != nil
		mapped := e.mapErr(r, err, sent)
		switch {
		case resp != nil:
			// A redirect the backstop refused: the request to this (allowed)
			// host was sent and answered, so the credential did reach it.
			// The refusal itself has its DESTINATION_REFUSED row.
			markSent(ctx, u, statusClass(resp.StatusCode))
			_ = resp.Body.Close() // net/http closes it already; closing twice is safe
		case errors.Is(mapped, ErrActionRejected):
			// RGT-537: the guard refused the dial of the first request;
			// nothing was written, so nothing was executed.
		case !errors.Is(mapped, ErrDestinationRefused):
			// A transport failure after dispatch (a dial refused by the
			// backstop sent nothing and is not an executed action).
			markSent(ctx, u, "error")
		}
		return nil, mapped
	}
	defer func() { _ = resp.Body.Close() }()
	host := u.Hostname()
	markSent(ctx, u, statusClass(resp.StatusCode))

	// RGT-542: read a CONSTANT margin past the cap (see scrub.go), so a
	// secret that straddles the cap is seen whole and replaced before the cut.
	// The body is scrubbed as one buffer, so chunk boundaries cannot split a
	// match. Nothing here depends on the secret except a complete match.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxResponseBytes+1+scrubMargin))
	if err != nil {
		log.Warn("action upstream read failed", "action", e.name, "host", host, "reason", reasonOf(err))
		return nil, execErr("Upstream %s %s failed (%s).", r.method, redact(r.url), reasonOf(err))
	}
	// atLimit: the read stopped at its limit, so more bytes may be unread.
	atLimit := int64(len(raw)) >= cfg.MaxResponseBytes+1+scrubMargin
	redacted := false
	withheld := false
	if resp.StatusCode < 300 { // error statuses never return the body (below)
		if ce := strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))); ce != "" && ce != "identity" {
			raw, withheld = nil, true
		} else if sc != nil {
			raw, redacted = sc.scrubBytes(raw, true)
		}
	}
	truncated := atLimit && !withheld
	if int64(len(raw)) > cfg.MaxResponseBytes {
		raw, truncated = raw[:cfg.MaxResponseBytes], true
	}
	log.Info("action upstream response", "action", e.name, "host", host, "status", resp.StatusCode)

	// Python (urllib) raises on 4xx/5xx and on redirects it cannot follow.
	// The body is read for symmetry but never placed in the error.
	if resp.StatusCode >= 400 {
		return nil, execErr("Upstream %s %s returned HTTP %d.", r.method, redact(r.url), resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return nil, execErr("Upstream %s %s returned HTTP %d (redirects are not followed).", r.method, redact(r.url), resp.StatusCode)
	}
	headers, hdrHit := flattenHeaders(resp.Header, sc)
	ct, ctHit := sc.scrubString(contentType(resp.Header.Get("Content-Type")), true)
	redacted = redacted || hdrHit || ctHit
	out := map[string]any{
		"status":       resp.StatusCode,
		"headers":      headers,
		"body_text":    strings.ToValidUTF8(string(raw), "�"),
		"content_type": ct,
		"truncated":    truncated,
	}
	if withheld {
		out["body_withheld"] = "content-encoding"
	}
	if redacted {
		// A boolean only: the agent learns that the upstream reflected the
		// credential, not how often or where.
		out["redacted"] = true
		markRedacted(ctx)
	}
	return out, nil
}

// flattenHeaders joins repeated headers with ", " and scrubs names and values
// (an upstream can echo the secret as a header name too). Names that scrub to
// the same marker are merged. It reports whether anything was replaced.
func flattenHeaders(h http.Header, sc *scrubber) (map[string]any, bool) {
	out := make(map[string]any, len(h))
	hit := false
	for k, vs := range h {
		clean := make([]string, len(vs))
		for i, v := range vs {
			var c bool
			clean[i], c = sc.scrubString(v, true)
			hit = hit || c
		}
		key, c := sc.scrubString(k, true)
		hit = hit || c
		val := strings.Join(clean, ", ")
		if prev, dup := out[key]; dup {
			val = prev.(string) + ", " + val
		}
		out[key] = val
	}
	return out, hit
}

// contentType mirrors email.message.get_content_type(): the lower-case media
// type, "text/plain" when absent or malformed.
func contentType(v string) string {
	if v == "" {
		return "text/plain"
	}
	mt, _, err := mime.ParseMediaType(v)
	if err != nil || !strings.Contains(mt, "/") {
		return "text/plain"
	}
	return mt
}

// reasonOf classifies a transport error without echoing its text.
func reasonOf(err error) string {
	var (
		unknownCA x509.UnknownAuthorityError
		certInv   x509.CertificateInvalidError
		hostErr   x509.HostnameError
		verifyErr *tls.CertificateVerificationError
	)
	switch {
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &unknownCA), errors.As(err, &certInv), errors.As(err, &hostErr), errors.As(err, &verifyErr):
		return "tls certificate verification failed"
	}
	var tlsRec tls.RecordHeaderError
	if errors.As(err, &tlsRec) {
		return "tls handshake failed"
	}
	return "network error"
}

// mapGuard turns a netguard refusal into a caller-safe error, or nil when err
// is not a refusal. A refusal of what the caller asked for is an
// ErrActionRejected (a client error, HTTP 422) only when sent is false: nothing
// was written to the network. After a request went out (a redirect hop the
// guard refused), the error is a plain execution error, so a caller does not
// retry a POST that already ran (RGT-527, RGT-537). DNS failures and the
// guard's own failures are never the caller's doing.
func mapGuard(err error, sent bool) error {
	var be *netguard.BlockedError
	if !errors.As(err, &be) {
		return nil
	}
	refuse := rejectErr
	if sent {
		refuse = execErr
	}
	switch be.Reason {
	case netguard.ReasonAddress:
		return refuse("Refusing to call private/internal address for host %q. Start the server with --allow-private-network if this is intentional.", be.Host)
	case netguard.ReasonDNS:
		return execErr("DNS resolution failed for host %q.", be.Host)
	case netguard.ReasonInternalErr, netguard.ReasonNetwork:
		return execErr("Refusing outbound request: %s (%s).", be.Detail, string(be.Reason))
	case netguard.ReasonScheme:
		return refuse("%s", be.Detail)
	case netguard.ReasonAllowlist:
		return refuse("Host %q is not on this action's allow-list.", be.Host)
	default:
		return refuse("Refusing outbound request: %s (%s).", be.Detail, string(be.Reason))
	}
}

// mapErr turns a guard refusal or transport error into a caller-safe error.
// sent reports whether a request was written before err.
func (e *endpoint) mapErr(r *outReq, err error, sent bool) error {
	var ae *Error
	if errors.As(err, &ae) && errors.Is(ae, ErrDestinationRefused) {
		return ae // a backstop refusal from the dialer or a redirect hop
	}
	if m := mapGuard(err, sent); m != nil {
		return m
	}
	return execErr("Upstream %s %s failed (%s).", r.method, redact(r.url), reasonOf(err))
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// authorizeDestination applies the destination policy (RGT-523).
func (c *Config) authorizeDestination(ctx context.Context, action string, u *url.URL) (context.Context, error) {
	if c.UnrestrictedDestinations {
		return ctx, nil
	}
	if c.Destinations == nil {
		return ctx, errNoPolicy
	}
	return c.Destinations.authorize(ctx, action, u)
}

// portNum is u's port, defaulting from the scheme (0 when malformed; the
// guard has already refused those).
func portNum(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if strings.EqualFold(u.Scheme, "http") {
		return 80
	}
	return 443
}

// isOwnAddress reports whether host:port is one of Config.OwnAddresses.
func (c *Config) isOwnAddress(host string, port int) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, e := range c.OwnAddresses {
		h, p, err := net.SplitHostPort(e)
		if err != nil {
			continue
		}
		if n, err := strconv.Atoi(p); err != nil || n != port {
			continue
		}
		h = strings.ToLower(strings.Trim(h, "[]"))
		wildcard := h == "" || h == "0.0.0.0" || h == "::"
		if h == host || ((wildcard || netguard.IsLoopbackHost(h)) && netguard.IsLoopbackHost(host)) {
			return true
		}
	}
	return false
}

// ownCheck is the backstop for the dial and redirect hops.
type ownCheck struct{ c *Config }

// errOwnAddress is a destination refusal (403): the vault's own API is never
// a destination, whatever the policy says.
var errOwnAddress = &Error{kind: ErrDestinationRefused, msg: "destination refused: the vault server's own address is never a destination."}

func (o ownCheck) CheckDial(_ context.Context, host string, port int) error {
	if o.c.isOwnAddress(host, port) {
		return errOwnAddress
	}
	return nil
}

func (o ownCheck) CheckRedirect(_ context.Context, _, next *url.URL) error {
	if o.c.isOwnAddress(next.Hostname(), portNum(next)) {
		return errOwnAddress
	}
	return nil
}

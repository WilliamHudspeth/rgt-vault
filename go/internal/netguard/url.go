package netguard

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// MaxURLLength caps the URL length accepted by CheckURL.
const MaxURLLength = 2048

var numericLabel = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]*|[0-9]+)$`)

// CheckURL validates raw for use as an outbound target and returns the parsed
// URL. It is purely syntactic (no DNS): the address policy is applied when the
// connection is made (DialContext), so what is validated is what is dialled.
//
// Refused: empty/oversized/non-printable-ASCII URLs; schemes other than https
// (http only to a loopback host, or to any host with WithAllowInsecureHTTP,
// RGT-509); embedded userinfo; missing,
// non-ASCII (IDN must be supplied as punycode), percent-encoded or
// zone-qualified hosts; ambiguous numeric IPv4 forms (decimal "2130706433",
// octal "0177.0.0.1", hex "0x7f.1", short "127.1"); malformed ports;
// forbidden IP literals; and hosts missing from the allow-list.
func (g *Guard) CheckURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, blocked(ReasonURL, "", "url is empty")
	}
	if len(raw) > MaxURLLength {
		return nil, blocked(ReasonURL, "", "url is too long")
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= 0x20 || c >= 0x7f {
			return nil, blocked(ReasonURL, "", "url contains whitespace, control or non-ASCII characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		// err quotes the whole URL; drop it.
		return nil, blocked(ReasonURL, "", "url is not parseable")
	}
	return g.checkParsed(u)
}

// checkParsed validates an already-parsed URL (used for redirect hops).
func (g *Guard) checkParsed(u *url.URL) (*url.URL, error) {
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		// RGT-509: https, or http to a loopback host (the credential never
		// leaves the machine), like the client transport's CheckBaseURL.
		// Plain http to any other host is the explicit override.
		if !g.allowInsecure && !IsLoopbackHost(u.Hostname()) {
			return nil, blocked(ReasonScheme, "", "plain http:// is refused for requests that carry a credential unless the host is loopback; use https")
		}
	default:
		return nil, blocked(ReasonScheme, "", "scheme "+strconv.Quote(scheme)+" is not allowed; allowed: [https]")
	}
	if u.Opaque != "" {
		return nil, blocked(ReasonURL, "", "opaque URLs are not allowed")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return nil, blocked(ReasonUserinfo, "", "credentials in the URL are not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, blocked(ReasonHost, "", "URL is missing a hostname")
	}
	norm, ip, err := normalizeHost(host)
	if err != nil {
		return nil, err
	}
	port, err := portOf(u, scheme)
	if err != nil {
		return nil, err
	}
	if !g.hostAllowed(norm, port) {
		return nil, blocked(ReasonAllowlist, norm, "host:port is not on the allow-list")
	}
	if ip.IsValid() {
		if err := checkAddr(ip, g.allowPrivate, norm); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func portOf(u *url.URL, scheme string) (int, error) {
	p := u.Port()
	if p == "" {
		if scheme == "http" {
			return 80, nil
		}
		return 443, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, blocked(ReasonPort, u.Hostname(), "port must be 1-65535")
	}
	return n, nil
}

// normalizeHost validates the hostname and returns its lower-case form plus
// the parsed address when it is an IP literal.
func normalizeHost(host string) (string, netip.Addr, error) {
	if strings.ContainsRune(host, '%') {
		return "", netip.Addr{}, blocked(ReasonHost, "", "percent-encoded hosts and IPv6 zone identifiers are not allowed")
	}
	if strings.Contains(host, ":") { // IPv6 literal (brackets already stripped)
		a, err := netip.ParseAddr(host)
		if err != nil {
			return "", netip.Addr{}, blocked(ReasonHost, "", "malformed IPv6 literal")
		}
		return strings.ToLower(a.String()), a, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.String(), a, nil
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return "", netip.Addr{}, blocked(ReasonHost, "", "hostname has an invalid length")
	}
	labels := strings.Split(trimmed, ".")
	allNumeric := true
	for _, l := range labels {
		if l == "" {
			return "", netip.Addr{}, blocked(ReasonHost, "", "hostname has an empty label")
		}
		if len(l) > 63 {
			return "", netip.Addr{}, blocked(ReasonHost, "", "hostname label is longer than 63 characters")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			case c >= 0x80:
				return "", netip.Addr{}, blocked(ReasonHost, "", "non-ASCII hostnames are not allowed; supply IDNs in punycode (xn--) form")
			default:
				return "", netip.Addr{}, blocked(ReasonHost, "", "hostname contains an invalid character")
			}
		}
		if !numericLabel.MatchString(l) {
			allNumeric = false
		}
	}
	if allNumeric {
		return "", netip.Addr{}, blocked(ReasonHost, "", "ambiguous numeric IPv4 form (decimal/octal/hex/short); use dotted-decimal")
	}
	return strings.ToLower(trimmed), netip.Addr{}, nil
}

// IsLoopbackHost reports whether host is "localhost" (one trailing dot allowed)
// or a loopback IP literal
// (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104). host is a bare hostname as
// url.URL.Hostname returns it (brackets stripped); a zone or a percent
// sign makes it not loopback. It is a name check only: whether the address
// may be dialled is still the guard's address policy.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSuffix(host, ".") // "localhost." is the same name
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if strings.ContainsRune(host, '%') {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	return err == nil && ip.IsLoopback()
}

// CheckOutboundURL is the shared scheme policy for outbound webhook and
// notification URLs that are not routed through a Guard (RGT-509): an
// absolute https URL, or an http URL whose host is loopback, with no
// userinfo, a host that passes the guard's host rules (normalizeHost: no
// zones, percent-encoding, IDN or ambiguous numeric forms) and a valid port. Plain http to any other host is refused unless allowInsecure is
// the operator's explicit override. It is syntactic only: it does not resolve
// names or apply the address policy. The error never contains the URL (it
// may carry a token in its path).
func CheckOutboundURL(raw string, allowInsecure bool) error {
	if raw == "" {
		return blocked(ReasonURL, "", "url is empty")
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= 0x20 || c >= 0x7f {
			return blocked(ReasonURL, "", "url contains whitespace, control or non-ASCII characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return blocked(ReasonURL, "", "url is not parseable")
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return blocked(ReasonHost, "", "url must be absolute and have a host")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return blocked(ReasonUserinfo, "", "credentials in the URL are not allowed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" || scheme == "http" {
		// The same host and port rules as Guard.CheckURL (zones, percent
		// encoding, IDN, ambiguous numeric forms, bad ports), so the webhook
		// check and the actions cannot drift apart.
		if _, _, err := normalizeHost(u.Hostname()); err != nil {
			return err
		}
		if _, err := portOf(u, scheme); err != nil {
			return err
		}
	}
	switch scheme {
	case "https":
		return nil
	case "http":
		if allowInsecure || IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return blocked(ReasonScheme, "", "plain http:// to a non-loopback host is refused: use https:// (or set the explicit insecure-http override)")
	default:
		return blocked(ReasonScheme, "", "scheme is not allowed; use https:// (http:// only to a loopback host)")
	}
}

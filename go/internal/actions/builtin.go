package actions

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
)

// Defaults.
const (
	DefaultTimeout          = 15 * time.Second
	DefaultMaxResponseBytes = 1 << 20 // 1 MiB, as Python's _MAX_RESPONSE_BYTES
	DefaultMaxRequestBytes  = 1 << 20
	DefaultOpenAIBaseURL    = "https://api.openai.com"
	// MaxResponseBytesLimit is the largest Config.MaxResponseBytes accepted
	// (RGT-542): the response is held and scrubbed in memory, with 32-bit
	// offsets, so the cap is bounded rather than trusted.
	MaxResponseBytesLimit = 64 << 20
)

// Config is the operator-level policy for the built-in HTTP actions. The zero
// value is the strictest: https only, public addresses only, no redirects.
type Config struct {
	// AllowPrivateNetwork is the --allow-private-network switch: loopback,
	// RFC1918, CGNAT and ULA targets become reachable. Link-local/metadata,
	// multicast and unspecified addresses never are.
	AllowPrivateNetwork bool
	// AllowInsecureHTTP is the explicit override that permits http:// to any
	// host (the bearer token would travel in clear text). Without it, http://
	// is accepted only to a loopback host (RGT-509).
	AllowInsecureHTTP bool
	// HostAllowlist restricts targets per action: the key is an action name
	// (or "*" for every HTTP action without its own entry), the value a list of
	// "host", "host:port" or "*.suffix[:port]" entries. An action with no entry
	// is limited only by the address policy; an entry with an EMPTY list denies
	// every host (fail closed).
	HostAllowlist map[string][]string
	// Destinations binds each secret to the hosts it may be sent to
	// (RGT-523). Without it every HTTP action is refused (NO_LIST), unless
	// UnrestrictedDestinations is set.
	Destinations *DestinationPolicy
	// UnrestrictedDestinations turns the destination check off: any host
	// the address policy allows is accepted. Never set by the server; it
	// exists for library users and tests that need the old behaviour, and it
	// must be asked for explicitly.
	UnrestrictedDestinations bool
	// OwnAddresses are the host:port pairs this process listens on (the
	// server's --host/--port). The HTTP actions refuse them as destinations,
	// for the first request and every redirect hop, so an agent cannot use a
	// secret against the vault's own API over loopback (RGT-509). A loopback
	// or wildcard entry ("127.0.0.1:8765", ":8765", "0.0.0.0:8765") covers
	// every loopback name for that port.
	OwnAddresses []string
	// OwnAddrSet is the same list, replaceable after start-up: serve sets the
	// address the listener really bound (a --port 0 listener has no port
	// before it listens). Both lists apply.
	OwnAddrSet *AddrSet
	// ownCache holds resolved named own addresses (see own.go).
	ownCache *ownResolveCache
	// OnExecuted receives one record per HTTP action that was sent (RGT-527),
	// after the response status is known. The server writes the
	// ACTION_EXECUTED audit row from it. An error withholds the result.
	OnExecuted func(ctx context.Context, e Executed) error
	// HeaderAllowlist, when non-empty, limits which caller headers are accepted
	// (case-insensitive names).
	HeaderAllowlist []string
	// MaxRedirects is how many redirects are followed (0 = refuse; max 10).
	MaxRedirects int
	// Timeout bounds one upstream request (default 15 s).
	Timeout time.Duration
	// MaxResponseBytes caps the response body returned (default 1 MiB; the
	// rest is dropped and "truncated" is set).
	MaxResponseBytes int64
	// MaxRequestBytes caps a request body (default 1 MiB).
	MaxRequestBytes int64
	// RootCAs replaces the system trust pool. Verification stays on.
	RootCAs *x509.CertPool
	// Resolver and DialFunc are test seams below the guard (see netguard).
	Resolver netguard.Resolver
	DialFunc netguard.DialFunc
	// Logger receives action, host and status only; never the secret, headers,
	// bodies or paths. nil discards.
	Logger *slog.Logger
}

func (c *Config) defaults() {
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if c.MaxRequestBytes <= 0 {
		c.MaxRequestBytes = DefaultMaxRequestBytes
	}
}

type builtins struct {
	cfg     Config
	log     *slog.Logger
	allowed map[string]struct{}
	eps     map[string]*endpoint
}

func newBuiltins(cfg Config) (*builtins, error) {
	cfg.defaults()
	if cfg.MaxResponseBytes > MaxResponseBytesLimit {
		return nil, fmt.Errorf("actions: MaxResponseBytes %d exceeds the limit of %d bytes", cfg.MaxResponseBytes, MaxResponseBytesLimit)
	}
	// RGT-509: a malformed own address must fail loudly. Skipping it would
	// silently turn the protection off for that address.
	for _, e := range cfg.OwnAddresses {
		if err := ValidateOwnAddress(e); err != nil {
			return nil, fmt.Errorf("actions: OwnAddresses: %w", err)
		}
	}
	cfg.ownCache = &ownResolveCache{}
	b := &builtins{cfg: cfg, log: loggerOrDiscard(cfg.Logger), eps: map[string]*endpoint{}}
	if len(cfg.HeaderAllowlist) > 0 {
		b.allowed = map[string]struct{}{}
		for _, h := range cfg.HeaderAllowlist {
			b.allowed[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
		}
	}
	for _, n := range []string{"openai_chat", "http_get_with_auth", "http_post_with_auth"} {
		ep, err := b.newEndpoint(n)
		if err != nil {
			return nil, err
		}
		b.eps[n] = ep
	}
	return b, nil
}

func (b *builtins) newEndpoint(name string) (*endpoint, error) {
	opts := []netguard.Option{
		netguard.WithAllowPrivate(b.cfg.AllowPrivateNetwork),
		netguard.WithAllowInsecureHTTP(b.cfg.AllowInsecureHTTP),
		netguard.WithMaxRedirects(b.cfg.MaxRedirects),
		netguard.WithTimeout(b.cfg.Timeout),
	}
	// A present entry, even an empty one, restricts the action (an empty list
	// denies every host); only an absent entry falls through to "*".
	list, ok := b.cfg.HostAllowlist[name]
	if !ok {
		list, ok = b.cfg.HostAllowlist["*"]
	}
	if ok {
		opts = append(opts, netguard.WithAllowedHosts(list...))
	}
	if b.cfg.RootCAs != nil {
		opts = append(opts, netguard.WithRootCAs(b.cfg.RootCAs))
	}
	if b.cfg.Resolver != nil {
		opts = append(opts, netguard.WithResolver(b.cfg.Resolver))
	}
	if b.cfg.DialFunc != nil {
		opts = append(opts, netguard.WithDialFunc(b.cfg.DialFunc))
	}
	g, err := netguard.NewGuard(opts...)
	if err != nil {
		return nil, fmt.Errorf("actions: %s: %w", name, err)
	}
	return &endpoint{name: name, guard: g, client: g.Client()}, nil
}

// NewBuiltinRegistry returns a registry holding the four built-in actions.
func NewBuiltinRegistry(cfg Config) (*Registry, error) {
	r := NewRegistry(cfg.Logger)
	if err := RegisterBuiltins(r, cfg); err != nil {
		return nil, err
	}
	if cfg.OnExecuted != nil {
		r.SetExecutedHook(cfg.OnExecuted)
	}
	return r, nil
}

// RegisterBuiltins registers openai_chat, http_get_with_auth,
// http_post_with_auth and echo (in Python's order).
func RegisterBuiltins(r *Registry, cfg Config) error {
	b, err := newBuiltins(cfg)
	if err != nil {
		return err
	}
	specs := []Spec{
		{
			Name: "openai_chat",
			Description: "POST to an OpenAI-compatible /v1/chat/completions endpoint. " +
				"The leased secret is sent as a Bearer token. Returns the " +
				"upstream response (status, headers, body_text).",
			ParamsSchema: []string{"model", "messages", "base_url", "max_tokens", "temperature"},
			Fn:           b.openaiChat,
			Destination:  b.destOpenAI,
		},
		{
			Name:         "http_get_with_auth",
			Description:  "GET a URL with the leased secret as a Bearer token.",
			ParamsSchema: []string{"url", "headers"},
			Fn:           b.httpGet,
			Destination:  b.destGet,
		},
		{
			Name:         "http_post_with_auth",
			Description:  "POST to a URL with the leased secret as a Bearer token.",
			ParamsSchema: []string{"url", "body", "headers"},
			Fn:           b.httpPost,
			Destination:  b.destPost,
		},
		{
			Name:          "echo",
			NoDestination: true,
			Description: "Diagnostic. Returns a fixed object confirming the lease " +
				"worked; the secret is NEVER included in the response.",
			ParamsSchema: []string{"message"},
			Fn:           echo,
		},
	}
	for _, s := range specs {
		if err := r.Register(s); err != nil {
			return err
		}
	}
	return nil
}

func echo(_ context.Context, secret []byte, params map[string]any) (map[string]any, error) {
	// Deliberately does NOT return the secret: this exists so an operator can
	// confirm the lease + auth + policy path end to end.
	msg, ok := params["message"]
	if !ok {
		msg = "lease ok; secret NOT returned"
	}
	return map[string]any{
		"ok":            true,
		"leaked_secret": false,
		"secret_len":    len(secret),
		"message":       msg,
	}, nil
}

func (b *builtins) requestHeaders(params map[string]any) (map[string]string, error) {
	return ValidateHeaders(params["headers"], b.allowed)
}

// planGet validates params and builds the request (no network, no secret).
func (b *builtins) planGet(params map[string]any) (*outReq, error) {
	url, ok := params["url"].(string)
	if !ok || url == "" {
		return nil, rejectErr("'url' is required and must be a string.")
	}
	h, err := b.requestHeaders(params)
	if err != nil {
		return nil, err
	}
	if _, err := b.eps["http_get_with_auth"].guard.CheckURL(url); err != nil {
		return nil, guardOrGeneric(err)
	}
	return &outReq{method: http.MethodGet, url: url, headers: h}, nil
}

func (b *builtins) planPost(params map[string]any) (*outReq, error) {
	url, ok := params["url"].(string)
	if !ok || url == "" {
		return nil, rejectErr("'url' is required and must be a string.")
	}
	h, err := b.requestHeaders(params)
	if err != nil {
		return nil, err
	}
	var body []byte
	switch v := params["body"].(type) {
	case nil:
	case string:
		body = []byte(v)
	default:
		body, err = json.Marshal(v)
		if err != nil {
			return nil, rejectErr("'body' is not JSON-serialisable.")
		}
	}
	if int64(len(body)) > b.cfg.MaxRequestBytes {
		return nil, rejectErr("Request body exceeds %d bytes.", b.cfg.MaxRequestBytes)
	}
	if _, err := b.eps["http_post_with_auth"].guard.CheckURL(url); err != nil {
		return nil, guardOrGeneric(err)
	}
	if len(body) > 0 {
		if _, has := h["Content-Type"]; !has {
			h["Content-Type"] = "application/json"
		}
	}
	return &outReq{method: http.MethodPost, url: url, headers: h, body: body}, nil
}

func guardOrGeneric(err error) error {
	if m := mapGuard(err, false); m != nil {
		return m
	}
	return rejectErr("'url' is not acceptable.")
}

// destination applies to the URL exactly what send applies before it dials:
// the endpoint's guard (scheme, host and allow-list rules) and the refusal of
// the server's own addresses. The destination shown to the operator therefore
// is the destination that is dialled, and a URL the action refuses is
// invalid here too (RGT-543). The refusals that need the secret (its length)
// or a DNS answer (an own address behind a name, a private address) cannot be
// known before the lease and still happen after the approval.
func (b *builtins) destination(endpoint, rawURL string) (*url.URL, error) {
	u, err := b.eps[endpoint].guard.CheckURL(rawURL)
	if err != nil {
		return nil, err
	}
	if b.cfg.isOwnName(u.Hostname(), portNum(u)) {
		return nil, errOwnFirst
	}
	return u, nil
}

// destGet, destPost and destOpenAI return the URL the action would send to,
// after the same validation the action runs (RGT-543).
func (b *builtins) destGet(params map[string]any) (*url.URL, error) {
	r, err := b.planGet(params)
	if err != nil {
		return nil, err
	}
	return b.destination("http_get_with_auth", r.url)
}

func (b *builtins) destPost(params map[string]any) (*url.URL, error) {
	r, err := b.planPost(params)
	if err != nil {
		return nil, err
	}
	return b.destination("http_post_with_auth", r.url)
}

func (b *builtins) destOpenAI(params map[string]any) (*url.URL, error) {
	r, err := b.planOpenAI(params)
	if err != nil {
		return nil, err
	}
	return b.destination("openai_chat", r.url)
}

func (b *builtins) httpGet(ctx context.Context, secret []byte, params map[string]any) (map[string]any, error) {
	r, err := b.planGet(params)
	if err != nil {
		return nil, err
	}
	return b.eps["http_get_with_auth"].send(ctx, &b.cfg, b.log, r, secret)
}

func (b *builtins) httpPost(ctx context.Context, secret []byte, params map[string]any) (map[string]any, error) {
	r, err := b.planPost(params)
	if err != nil {
		return nil, err
	}
	return b.eps["http_post_with_auth"].send(ctx, &b.cfg, b.log, r, secret)
}

type chatBody struct {
	Model       string   `json:"model"`
	Messages    []any    `json:"messages"`
	MaxTokens   *int64   `json:"max_tokens,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
}

func (b *builtins) planOpenAI(params map[string]any) (*outReq, error) {
	model, _ := params["model"].(string)
	if model == "" {
		return nil, rejectErr("'model' is required and must be a string.")
	}
	messages, ok := params["messages"].([]any)
	if !ok {
		return nil, rejectErr("'messages' is required and must be a list.")
	}
	if len(messages) == 0 {
		return nil, rejectErr("'messages' must not be empty.")
	}
	for i, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			return nil, rejectErr("'messages[%d]' must be a JSON object with 'role' and 'content' keys.", i)
		}
		if role, _ := msg["role"].(string); role == "" {
			return nil, rejectErr("'messages[%d].role' is required and must be a non-empty string.", i)
		}
		switch msg["content"].(type) {
		case string, []any:
		default:
			return nil, rejectErr("'messages[%d].content' is required and must be a string or list.", i)
		}
	}
	body := chatBody{Model: model, Messages: messages}
	if v, present := params["max_tokens"]; present && v != nil {
		n, ok := asInt64(v)
		if !ok {
			return nil, rejectErr("'max_tokens' must be an integer if provided.")
		}
		if n <= 0 || n > 1_000_000 {
			return nil, rejectErr("'max_tokens' must be an integer between 1 and 1,000,000.")
		}
		body.MaxTokens = &n
	}
	if v, present := params["temperature"]; present && v != nil {
		f, ok := asFloat64(v)
		if !ok {
			return nil, rejectErr("'temperature' must be a number if provided.")
		}
		if f < 0.0 || f > 2.0 || math.IsNaN(f) {
			return nil, rejectErr("'temperature' must be between 0.0 and 2.0 inclusive.")
		}
		body.Temperature = &f
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, rejectErr("'messages' is not JSON-serialisable.")
	}
	base := DefaultOpenAIBaseURL
	if v, present := params["base_url"]; present {
		s, ok := v.(string)
		if !ok {
			return nil, rejectErr("'base_url' must be a string if provided.")
		}
		base = s
	}
	ep := b.eps["openai_chat"]
	u, err := ep.guard.CheckURL(base)
	if err != nil {
		return nil, guardOrGeneric(err)
	}
	if strings.ContainsAny(base, "?#") || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, rejectErr("'base_url' must not contain a query or fragment.")
	}
	full := strings.TrimRight(base, "/") + "/v1/chat/completions"
	return &outReq{
		method:  http.MethodPost,
		url:     full,
		headers: map[string]string{"Content-Type": "application/json"},
		body:    raw,
	}, nil
}

func (b *builtins) openaiChat(ctx context.Context, secret []byte, params map[string]any) (map[string]any, error) {
	r, err := b.planOpenAI(params)
	if err != nil {
		return nil, err
	}
	return b.eps["openai_chat"].send(ctx, &b.cfg, b.log, r, secret)
}

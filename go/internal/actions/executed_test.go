package actions

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
)

type execSink struct {
	mu   sync.Mutex
	rows []Executed
	err  error
}

func (s *execSink) hook(_ context.Context, e Executed) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = append(s.rows, e)
	return s.err
}

func useCtx() context.Context {
	return WithSecretUse(context.Background(), SecretUse{Agent: "coder", Namespace: "github", Name: "TOK"})
}

// RGT-527: one record per sent request, with host:port and status class, and
// never a path, query or the secret.
func TestExecutedStatusClasses(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("ok"))
		case "/bad":
			w.WriteHeader(404)
		case "/boom":
			w.WriteHeader(503)
		case "/moved":
			http.Redirect(w, r, "/ok", http.StatusFound)
		}
	}))
	u, _ := url.Parse(srv.URL)
	sink := &execSink{}
	cfg.OnExecuted = sink.hook
	r := registry(t, cfg)
	for path, want := range map[string]string{"/ok": "2xx", "/bad": "4xx", "/boom": "5xx", "/moved": "3xx"} {
		sink.rows = nil
		_, _ = r.Execute(useCtx(), "http_get_with_auth", []byte(testSecret),
			map[string]any{"url": srv.URL + path + "?token=" + testSecret})
		if len(sink.rows) != 1 {
			t.Fatalf("%s: %d rows", path, len(sink.rows))
		}
		e := sink.rows[0]
		if e.Status != want || e.Destination != u.Host || e.Action != "http_get_with_auth" ||
			e.Use.Agent != "coder" || e.Use.Name != "TOK" {
			t.Fatalf("%s: %+v", path, e)
		}
		d := e.AuditDetails()
		for _, bad := range []string{testSecret, "token", path[1:] + "?", "/ok", "Bearer"} {
			if strings.Contains(d, bad) {
				t.Fatalf("%s: details %q contain %q", path, d, bad)
			}
		}
		if d != "namespace=github agent=coder action=http_get_with_auth destination="+u.Host+" status="+want {
			t.Fatalf("details = %q", d)
		}
	}
}

func TestExecutedTransportError(t *testing.T) {
	srv, cfg := tlsServer(t, http.NotFoundHandler())
	srv.Close() // connection refused after authorisation
	sink := &execSink{}
	cfg.OnExecuted = sink.hook
	r := registry(t, cfg)
	if _, err := r.Execute(useCtx(), "http_get_with_auth", []byte(testSecret), map[string]any{"url": srv.URL + "/x"}); err == nil {
		t.Fatal("want error")
	}
	if len(sink.rows) != 1 || sink.rows[0].Status != "error" {
		t.Fatalf("rows = %+v", sink.rows)
	}
}

// Nothing was sent: no row for a bad URL, a bad secret, a blocked address,
// a failed param check, or echo (no destination).
func TestExecutedNotSent(t *testing.T) {
	_, cfg := tlsServer(t, http.NotFoundHandler())
	cfg.AllowPrivateNetwork = false
	sink := &execSink{}
	cfg.OnExecuted = sink.hook
	r := registry(t, cfg)
	calls := []struct {
		action string
		secret string
		params map[string]any
	}{
		{"http_get_with_auth", testSecret, map[string]any{"url": "https://127.0.0.1:1/x"}}, // private address
		{"http_get_with_auth", testSecret, map[string]any{"url": "http://example.invalid/x"}},
		{"http_get_with_auth", "bad\nsecret", map[string]any{"url": "https://example.invalid/x"}},
		{"http_get_with_auth", testSecret, map[string]any{"nope": 1}},
		{"echo", testSecret, nil},
	}
	for _, c := range calls {
		_, _ = r.Execute(useCtx(), c.action, []byte(c.secret), c.params)
	}
	if len(sink.rows) != 0 {
		t.Fatalf("rows = %+v", sink.rows)
	}
}

// A hook error withholds the result: the audit record is the point.
func TestExecutedHookFailureWithholdsResult(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("body")) }))
	sink := &execSink{err: errors.New("disk full")}
	cfg.OnExecuted = sink.hook
	r := registry(t, cfg)
	out, err := r.Execute(useCtx(), "http_get_with_auth", []byte(testSecret), map[string]any{"url": srv.URL})
	if err == nil || out != nil || !strings.Contains(err.Error(), "audit write failed") ||
		strings.Contains(err.Error(), "disk full") {
		t.Fatalf("out=%v err=%v", out, err)
	}
}

// Without a hook (library callers) nothing changes.
func TestExecutedNoHook(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("body")) }))
	r := registry(t, cfg)
	if out, err := r.Execute(useCtx(), "http_get_with_auth", []byte(testSecret), map[string]any{"url": srv.URL}); err != nil || out["status"] != 200 {
		t.Fatalf("%v %v", out, err)
	}
}

// A refused destination is DESTINATION_REFUSED only: no executed record.
func TestExecutedRefusedDestinationNoRecord(t *testing.T) {
	e := newDestEnv(t)
	sink := &execSink{}
	r := e.registry("destinations:\n  github/GITHUB_TOKEN: [\"a.test:PORTA\"]\n", DestinationsEnforce,
		func(c *Config) { c.OnExecuted = sink.hook })
	use := &SecretUse{Agent: "coder", Namespace: "github", Name: "GITHUB_TOKEN", Purpose: "ci"}
	if _, err := e.get(r, use, e.bURL("/x")); err == nil {
		t.Fatal("want refusal")
	}
	if len(sink.rows) != 0 {
		t.Fatalf("rows after refusal = %+v", sink.rows)
	}
	if _, err := e.get(r, use, e.aURL("/x")); err != nil {
		t.Fatal(err)
	}
	if len(sink.rows) != 1 || sink.rows[0].Destination != "a.test:"+e.aPort {
		t.Fatalf("rows = %+v", sink.rows)
	}
}

func TestExecutedStatusClassBounds(t *testing.T) {
	for code, want := range map[int]string{99: "error", 100: "1xx", 204: "2xx", 599: "5xx", 600: "error"} {
		if got := statusClass(code); got != want {
			t.Errorf("%d -> %s", code, got)
		}
	}
}

func TestExecutedPanicAfterSend(t *testing.T) {
	sink := &execSink{}
	r := NewRegistry(nil)
	r.SetExecutedHook(sink.hook)
	_ = r.Register(Spec{Name: "p", Fn: func(ctx context.Context, _ []byte, _ map[string]any) (map[string]any, error) {
		u, _ := url.Parse("https://h.example:8443/secret/path?q=1")
		markSent(ctx, u, "2xx")
		panic("boom")
	}})
	if _, err := r.Execute(useCtx(), "p", nil, nil); err == nil {
		t.Fatal("want error")
	}
	if len(sink.rows) != 1 || sink.rows[0].Destination != "h.example:8443" {
		t.Fatalf("rows = %+v", sink.rows)
	}
}

// A redirect the backstop refuses: the first hop (an allowed host) received
// the request and the credential, so it has an ACTION_EXECUTED record (3xx)
// next to the DESTINATION_REFUSED row; the redirect target is never recorded
// as executed and is never contacted.
func TestExecutedRedirectRefusedAfterFirstHop(t *testing.T) {
	e := newDestEnv(t)
	sink := &execSink{}
	r := e.registry(allowAllRules+"destinations:\n  github/GITHUB_TOKEN: [\"a.test:PORTA\"]\n", DestinationsEnforce,
		func(c *Config) { c.MaxRedirects = 3; c.OnExecuted = sink.hook })
	_, err := e.get(r, &githubUse, e.aURL("/r-off"))
	wantRefused(t, err, ReasonRedirectOffList)
	if len(sink.rows) != 1 || sink.rows[0].Destination != "a.test:"+e.aPort || sink.rows[0].Status != "3xx" {
		t.Fatalf("rows = %+v", sink.rows)
	}
	e.assertBUntouched()
}

type refuseDial struct{}

func (refuseDial) CheckDial(context.Context, string, int) error {
	return &Error{kind: ErrDestinationRefused, msg: "dial refused"}
}
func (refuseDial) CheckRedirect(context.Context, *url.URL, *url.URL) error { return nil }

// A dial the backstop refuses sends nothing: it is not an executed action.
func TestExecutedDialRefusedNoRecord(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }))
	sink := &execSink{}
	cfg.OnExecuted = sink.hook
	r := registry(t, cfg)
	ctx := netguard.WithHostCheck(useCtx(), refuseDial{})
	_, err := r.Execute(ctx, "http_get_with_auth", []byte(testSecret), map[string]any{"url": srv.URL})
	if !errors.Is(err, ErrDestinationRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(sink.rows) != 0 {
		t.Fatalf("rows = %+v", sink.rows)
	}
}

func TestExecutedAuditFailureIsItsOwnClass(t *testing.T) {
	srv, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }))
	cfg.OnExecuted = (&execSink{err: errors.New("disk full")}).hook
	r := registry(t, cfg)
	_, err := r.Execute(useCtx(), "http_get_with_auth", []byte(testSecret), map[string]any{"url": srv.URL})
	if !errors.Is(err, ErrAuditAfterSend) || errors.Is(err, ErrActionExecution) ||
		!strings.Contains(err.Error(), "Do NOT retry") {
		t.Fatalf("err = %v", err)
	}
}

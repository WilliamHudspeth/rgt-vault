package hooks

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/validation"
)

// RGT-509: every place a webhook URL is configured applies
// netguard.CheckOutboundURL: https, or http to a loopback host; plain http to
// anything else only with the explicit override. Each site has its own test
// so removing the check from one site fails that site's test (mutation-checked
// by deleting the CheckOutboundURL call in each constructor).

// refused URLs shared by every site: the secret in them must never be echoed.
var refusedOutboundURLs = []string{
	"http://hooks.example.com/services/tok_SECRETPATH", // plain http, remote
	"http://203.0.113.9:8080/hook?key=tok_SECRETPATH",  // plain http, remote IP
	"HTTP://Hooks.Example.com/tok_SECRETPATH",          // scheme case
	"http://localhost.evil.example/tok_SECRETPATH",     // not loopback
	"http://127.0.0.1.evil.example/tok_SECRETPATH",     // not loopback
	"ftp://hooks.example.com/tok_SECRETPATH",           // wrong scheme
	"https://u:tok_SECRETPATH@hooks.example.com/x",     // userinfo
	"https://hooks.example.com:99999/tok_SECRETPATH",   // bad port
	"https://2130706433/tok_SECRETPATH",                // ambiguous numeric host
	"https://hooks.example.com%2f.evil/tok_SECRETPATH", // percent-encoded host
	"//hooks.example.com/tok_SECRETPATH",               // relative scheme
}

var acceptedOutboundURLs = []string{
	"https://hooks.example.com/services/tok_SECRETPATH",
	"http://127.0.0.1:9/hook",
	"http://localhost/hook",
	"http://[::1]:9/hook",
}

func TestWebhookHookURLSchemePolicy(t *testing.T) {
	for _, raw := range refusedOutboundURLs {
		_, err := NewWebhookHook(raw)
		if err == nil {
			t.Errorf("NewWebhookHook accepted %q", raw)
			continue
		}
		if !errors.Is(err, validation.ErrValidation) {
			t.Errorf("%q: error is not a validation error: %v", raw, err)
		}
		if strings.Contains(err.Error(), "SECRETPATH") {
			t.Errorf("%q: error echoes the URL: %v", raw, err)
		}
	}
	for _, raw := range acceptedOutboundURLs {
		if _, err := NewWebhookHook(raw); err != nil {
			t.Errorf("NewWebhookHook refused %q: %v", raw, err)
		}
	}
	// The error names the setting and the way out.
	_, err := NewWebhookHook("http://hooks.example.com/x")
	if err == nil || !strings.Contains(err.Error(), "webhook.url") || !strings.Contains(err.Error(), "allow_insecure_http") ||
		!strings.Contains(err.Error(), "https://") {
		t.Fatalf("error is not actionable: %v", err)
	}
	// The explicit override admits plain http to a remote host, and only that:
	// the other refusals stand.
	if _, err := NewWebhookHook("http://hooks.example.com/x", WithAllowInsecureHTTP(true)); err != nil {
		t.Fatalf("override refused: %v", err)
	}
	for _, raw := range []string{"ftp://hooks.example.com/x", "https://u:p@hooks.example.com/x", "https://2130706433/x"} {
		if _, err := NewWebhookHook(raw, WithAllowInsecureHTTP(true)); err == nil {
			t.Errorf("override admitted %q", raw)
		}
	}
	// The override and allow_remote are independent: http to a remote host
	// needs the override even with allow_remote.
	if _, err := NewWebhookHook("http://hooks.example.com/x", WithAllowRemote(true)); err == nil {
		t.Fatal("allow_remote alone admitted plain http to a remote host")
	}
}

func TestFromConfigWebhookURLSchemePolicy(t *testing.T) {
	cfg := func(url string, insecure bool) Config {
		return Config{Mode: "webhook", Webhook: &WebhookConfig{URL: url, AllowInsecureHTTP: insecure}}
	}
	_, err := FromConfig(cfg("http://hooks.example.com/x", false))
	if err == nil || !errors.Is(err, validation.ErrValidation) || !strings.Contains(err.Error(), "allow_insecure_http") {
		t.Fatalf("config accepted plain http to a remote host: %v", err)
	}
	if _, err := FromConfig(cfg("http://hooks.example.com/x", true)); err != nil {
		t.Fatalf("allow_insecure_http not honoured: %v", err)
	}
	if _, err := FromConfig(cfg("https://hooks.example.com/x", false)); err != nil {
		t.Fatal(err)
	}
	if _, err := FromConfig(cfg("http://127.0.0.1:9/x", false)); err != nil {
		t.Fatal(err)
	}
}

func TestEventWebhookURLSchemePolicy(t *testing.T) {
	for _, raw := range refusedOutboundURLs {
		_, err := NewEventWebhook(raw, true) // allowRemote does not lift the scheme rule
		if err == nil {
			t.Errorf("NewEventWebhook accepted %q", raw)
			continue
		}
		if strings.Contains(err.Error(), "SECRETPATH") {
			t.Errorf("%q: error echoes the URL: %v", raw, err)
		}
		if !errors.Is(err, netguard.ErrBlocked) {
			t.Errorf("%q: not a netguard refusal: %v", raw, err)
		}
	}
	for _, raw := range acceptedOutboundURLs {
		if _, err := NewEventWebhook(raw, false); err != nil {
			t.Errorf("NewEventWebhook refused %q: %v", raw, err)
		}
	}
	if _, err := NewEventWebhook("http://hooks.example.com/x", true, WithEventAllowInsecureHTTP(true)); err != nil {
		t.Fatalf("override refused: %v", err)
	}
	if _, err := NewEventWebhook("ftp://hooks.example.com/x", true, WithEventAllowInsecureHTTP(true)); err == nil {
		t.Fatal("override admitted ftp")
	}
}

// A refused webhook never gets a request: the constructor fails, so there is
// no hook to call. (Guards against a refactor that validates lazily.)
func TestRefusedWebhookURLNeverDials(t *testing.T) {
	hit := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit <- struct{}{} }))
	defer srv.Close()
	// srv is loopback http: accepted. A userinfo variant of it is refused.
	if _, err := NewWebhookHook(strings.Replace(srv.URL, "http://", "http://u:p@", 1)); err == nil {
		t.Fatal("userinfo URL accepted")
	}
	select {
	case <-hit:
		t.Fatal("a refused URL was called")
	default:
	}
}

// A plain-http URL admitted only because its host NAME is loopback must dial
// loopback only, even with allow_remote (a name that resolves elsewhere would
// get the bearer token in clear text). Mutation check: returning allowRemote
// unchanged fails the first case.
func TestRemoteAllowedPlainHTTPStaysOnLoopback(t *testing.T) {
	for _, c := range []struct {
		url                   string
		allowRemote, insecure bool
		want                  bool
	}{
		{"http://localhost:8080/x", true, false, false},
		{"HTTP://localhost/x", true, false, false},
		{"http://hooks.example.com/x", true, true, true}, // the explicit override
		{"https://hooks.example.com/x", true, false, true},
		{"https://hooks.example.com/x", false, false, false},
		{"http://localhost/x", false, true, false},
	} {
		if got := remoteAllowed(c.url, c.allowRemote, c.insecure); got != c.want {
			t.Errorf("remoteAllowed(%q, remote=%v, insecure=%v) = %v, want %v", c.url, c.allowRemote, c.insecure, got, c.want)
		}
	}
}

func TestEnvBool(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", " yes ", "On", "t", "y"} {
		if b, err := EnvBool("X", v); err != nil || !b {
			t.Errorf("%q = %v %v", v, b, err)
		}
	}
	for _, v := range []string{"", "0", "false", "No", "off", "f"} {
		if b, err := EnvBool("X", v); err != nil || b {
			t.Errorf("%q = %v %v", v, b, err)
		}
	}
	for _, v := range []string{"ture", "2", "enabled", "yes please"} {
		if _, err := EnvBool("RGT_X", v); err == nil || !strings.Contains(err.Error(), "RGT_X") {
			t.Errorf("%q accepted or unnamed: %v", v, err)
		}
	}
}

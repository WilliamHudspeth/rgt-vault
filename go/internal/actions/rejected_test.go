package actions

import (
	"errors"
	"testing"
)

// RGT-537: a refusal caused by the request (bad parameter, SSRF guard) is
// ErrActionRejected as well as ErrActionExecution; a fault is only the latter.
func TestRejectedVersusFault(t *testing.T) {
	r := registry(t, Config{})
	for _, c := range []struct {
		name   string
		action string
		params map[string]any
	}{
		{"missing url", "http_get_with_auth", map[string]any{}},
		{"private address", "http_get_with_auth", map[string]any{"url": "https://127.0.0.1/"}},
		{"plain http", "http_post_with_auth", map[string]any{"url": "http://api.example.com/", "body": "x"}},
		{"userinfo", "http_get_with_auth", map[string]any{"url": "https://u:p@api.example.com/"}},
		{"unknown param", "echo", map[string]any{"zzz": 1}},
		{"bad header", "http_get_with_auth", map[string]any{"url": "https://api.example.com/", "headers": "x"}},
	} {
		_, err := run(t, r, c.action, c.params)
		if !errors.Is(err, ErrActionRejected) || !errors.Is(err, ErrActionExecution) {
			t.Errorf("%s: %v is not a rejection", c.name, err)
		}
	}
	// A transport failure and an internal failure are faults, not rejections.
	for _, err := range []error{
		execErr("Upstream GET https://api.example.com failed (network error)."),
		execErr("DNS resolution failed for host %q.", "api.example.com"),
		execErr("The leased secret is empty and cannot be used as a bearer token."),
	} {
		if errors.Is(err, ErrActionRejected) || !errors.Is(err, ErrActionExecution) {
			t.Errorf("%v is classified as a rejection", err)
		}
	}
}

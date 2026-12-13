package actions

import (
	"context"
	"testing"
)

// RGT-543: ApprovalDestination is the validated host:port, computed with the
// action's own URL validation, before anything is leased.
func TestApprovalDestination(t *testing.T) {
	reg, err := NewBuiltinRegistry(Config{UnrestrictedDestinations: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	msgs := []any{map[string]any{"role": "user", "content": "hi"}}
	tests := []struct {
		name, action string
		params       map[string]any
		want         string
	}{
		{"https default port", "http_get_with_auth", map[string]any{"url": "https://Api.Example.COM./a/b?token=zzz"}, "api.example.com:443"},
		{"explicit port", "http_post_with_auth", map[string]any{"url": "https://api.example.com:8443/x", "body": "b"}, "api.example.com:8443"},
		{"http default port is 80", "http_get_with_auth", map[string]any{"url": "http://api.example.com/x"}, "api.example.com:80"},
		{"ipv6", "http_get_with_auth", map[string]any{"url": "https://[2606:4700:4700::1111]/x"}, "[2606:4700:4700::1111]:443"},
		{"openai default", "openai_chat", map[string]any{"model": "m", "messages": msgs}, "api.openai.com:443"},
		{"openai base_url", "openai_chat", map[string]any{"model": "m", "messages": msgs, "base_url": "https://llm.example.org:9000/p"}, "llm.example.org:9000"},
		{"userinfo", "http_get_with_auth", map[string]any{"url": "https://u:p@api.example.com/"}, DestinationInvalid},
		{"missing url", "http_get_with_auth", map[string]any{}, DestinationInvalid},
		{"bad headers", "http_get_with_auth", map[string]any{"url": "https://api.example.com/", "headers": "x"}, DestinationInvalid},
		{"bad openai params", "openai_chat", map[string]any{"model": "m"}, DestinationInvalid},
		{"echo sends nothing", "echo", map[string]any{"message": "m"}, ""},
		{"unknown action", "nope", map[string]any{"url": "https://api.example.com/"}, ""},
	}
	for _, tc := range tests {
		if got := reg.ApprovalDestination(tc.action, tc.params); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// An action that neither reports a destination nor says it sends nothing
	// is "<unknown>", never silently nothing.
	fn := func(context.Context, []byte, map[string]any) (map[string]any, error) { return nil, nil }
	if err := reg.Register(Spec{Name: "newaction", Fn: fn}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(Spec{Name: "quiet", Fn: fn, NoDestination: true}); err != nil {
		t.Fatal(err)
	}
	if got := reg.ApprovalDestination("newaction", nil); got != DestinationUnknown {
		t.Errorf("an action without Destination or NoDestination: %q, want %q", got, DestinationUnknown)
	}
	if got := reg.ApprovalDestination("quiet", nil); got != "" {
		t.Errorf("NoDestination action: %q", got)
	}
	// The same refusal as the action's: without AllowInsecureHTTP, http:// is
	// not a destination.
	strict, err := NewBuiltinRegistry(Config{UnrestrictedDestinations: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strict.ApprovalDestination("http_get_with_auth", map[string]any{"url": "http://api.example.com/x"}); got != DestinationInvalid {
		t.Errorf("plain http without the switch: %q", got)
	}
}

// RGT-543 x RGT-509: the destination shown is the destination dialled, so a
// URL the action refuses before dialling (the server's own address, in any of
// its loopback spellings) is "<invalid>", while http:// to another loopback
// port is shown as it is dialled.
func TestApprovalDestinationFollowsTheActionsRules(t *testing.T) {
	reg, err := NewBuiltinRegistry(Config{UnrestrictedDestinations: true, AllowPrivateNetwork: true, OwnAddresses: []string{"127.0.0.1:8765"}})
	if err != nil {
		t.Fatal(err)
	}
	get := func(u string) string {
		return reg.ApprovalDestination("http_get_with_auth", map[string]any{"url": u})
	}
	for _, own := range []string{
		"http://127.0.0.1:8765/v1/secrets", "http://localhost:8765/x", "http://localhost.:8765/x", "http://[::1]:8765/x", "http://LOCALHOST:8765/",
	} {
		if got := get(own); got != DestinationInvalid {
			t.Errorf("own address %s: %q, want %q", own, got, DestinationInvalid)
		}
	}
	if got := get("http://127.0.0.1:9000/x"); got != "127.0.0.1:9000" {
		t.Errorf("http to another loopback port: %q", got)
	}
	if got := get("http://localhost:9000/x"); got != "localhost:9000" {
		t.Errorf("http to localhost: %q", got)
	}
	if got := get("http://example.com/x"); got != DestinationInvalid {
		t.Errorf("http to a public host: %q", got)
	}
	// openai base_url goes through the same check.
	if got := reg.ApprovalDestination("openai_chat", map[string]any{"model": "m", "base_url": "http://127.0.0.1:8765",
		"messages": []any{map[string]any{"role": "user", "content": "x"}}}); got != DestinationInvalid {
		t.Errorf("openai base_url on the own address: %q", got)
	}
}

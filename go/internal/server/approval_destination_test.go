package server

// RGT-543: with --require-approval, the operator sees the action a secret is
// used with and the validated host:port it would be sent to (never the path or
// query) before approving. The destination is computed by the server from the
// URL the action was asked for; a plain lease, a decoy and a missing name still
// look the same to the agent.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
)

// parkAndList sends a request that the broker will park, waits for it to
// appear in the operator's list, denies it (so the call returns) and returns
// the entry.
func (e *testEnv) parkAndList(t *testing.T, method, path, token string, body any) map[string]any {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.call(method, path, token, body)
	}()
	var entry map[string]any
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && entry == nil {
		_, m, _ := e.call("GET", "/v1/requests", e.opTok, nil)
		if list, _ := m["requests"].([]any); len(list) > 0 {
			entry = list[0].(map[string]any)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if entry == nil {
		t.Fatalf("%s %s: the request was never parked", method, path)
	}
	if c, m, _ := e.call("POST", "/v1/requests/"+fmt.Sprint(entry["request_id"])+"/deny", e.opTok, map[string]any{"reason": "test"}); c != http.StatusOK {
		t.Fatalf("deny: %d %v", c, m)
	}
	<-done
	return entry
}

func TestApprovalRequestCarriesActionAndDestination(t *testing.T) {
	use := func(action string, params map[string]any) map[string]any {
		return map[string]any{"action": action, "agent": "bot", "purpose": "p", "params": params}
	}
	tests := []struct {
		name   string
		body   map[string]any
		action string // "use_action" the operator sees ("" = absent)
		dest   string // "destination" ("" = absent)
	}{
		{"get", use("http_get_with_auth", map[string]any{"url": "https://API.Example.com/v1/x?token=SECRET-QUERY#frag"}),
			"http_get_with_auth", "api.example.com:443"},
		{"get with port", use("http_get_with_auth", map[string]any{"url": "https://api.example.com:8443/a"}),
			"http_get_with_auth", "api.example.com:8443"},
		{"post", use("http_post_with_auth", map[string]any{"url": "https://hooks.example.com/services/T000/B000/XXXX", "body": "x"}),
			"http_post_with_auth", "hooks.example.com:443"},
		{"openai default", use("openai_chat", map[string]any{"model": "m", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
			"openai_chat", "api.openai.com:443"},
		{"openai base_url", use("openai_chat", map[string]any{"model": "m", "base_url": "https://llm.example.org:9000/prefix",
			"messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
			"openai_chat", "llm.example.org:9000"},
		{"ipv6", use("http_get_with_auth", map[string]any{"url": "https://[2606:4700:4700::1111]:8443/x"}),
			"http_get_with_auth", "[2606:4700:4700::1111]:8443"},
		// A URL the action itself would refuse: the operator is told so
		// (never shown the agent's text).
		{"plain http", use("http_get_with_auth", map[string]any{"url": "http://api.example.com/x"}),
			"http_get_with_auth", "<invalid>"},
		{"userinfo", use("http_get_with_auth", map[string]any{"url": "https://user:pw@evil.example/x"}),
			"http_get_with_auth", "<invalid>"},
		{"control characters", use("http_get_with_auth", map[string]any{"url": "https://evil.example\x1b[2J\r\n/x"}),
			"http_get_with_auth", "<invalid>"},
		{"no url", use("http_get_with_auth", map[string]any{}), "http_get_with_auth", "<invalid>"},
		// An action that sends nothing: the action name only.
		{"echo", use("echo", map[string]any{"message": "m"}), "echo", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5})
			entry := e.parkAndList(t, "POST", "/v1/secrets/open/k/use", e.agentTok, tc.body)
			if entry["action"] != "read" {
				t.Errorf("action = %v, want the unchanged %q", entry["action"], "read")
			}
			got := func(k string) string { s, _ := entry[k].(string); return s }
			if got("use_action") != tc.action || got("destination") != tc.dest {
				t.Errorf("use_action=%q destination=%q, want %q and %q (entry %v)", got("use_action"), got("destination"), tc.action, tc.dest, entry)
			}
			// Nothing but the validated host:port derived from the URL: no
			// path, query, fragment, user info or control character.
			if s := fmt.Sprint(entry); strings.ContainsAny(s, "\x1b\r\n") || strings.Contains(s, "SECRET-QUERY") ||
				strings.Contains(s, "XXXX") || strings.Contains(s, "pw@") || strings.Contains(s, "/v1/x") {
				t.Errorf("the entry carries agent-chosen URL text: %s", s)
			}
		})
	}
}

// An action that reports no destination and does not say it sends nothing is
// shown as "<unknown>": a new action can never silently show nothing.
func TestApprovalRequestOfAnUnreportedActionIsUnknown(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5})
	if err := e.stack.Actions.Register(actions.Spec{Name: "newaction", ParamsSchema: []string{"x"},
		Fn: func(context.Context, []byte, map[string]any) (map[string]any, error) { return map[string]any{}, nil }}); err != nil {
		t.Fatal(err)
	}
	entry := e.parkAndList(t, "POST", "/v1/secrets/open/k/use", e.agentTok,
		map[string]any{"action": "newaction", "agent": "bot", "purpose": "p", "params": map[string]any{}})
	if entry["use_action"] != "newaction" || entry["destination"] != "<unknown>" {
		t.Fatalf("entry: %v", entry)
	}
}

// A plain lease is not an HTTP action: only the action ("read") is shown.
func TestApprovalRequestOfAPlainLeaseHasNoDestination(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5})
	entry := e.parkAndList(t, "POST", "/v1/secrets/open/k/lease", e.agentTok, map[string]any{"agent": "bot", "purpose": "p"})
	if entry["action"] != "read" || entry["use_action"] != nil || entry["destination"] != nil {
		t.Fatalf("plain lease entry: %v", entry)
	}
}

// The capability path (secrets.use) carries the same context.
func TestApprovalRequestOfSecretsUseCarriesDestination(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5, harness: true})
	body := map[string]any{
		"capability": "secrets.use", "capability_token": e.sign("bot", "secrets.use", 1), "agent_id": "bot",
		"payload": map[string]any{"secret_name": "k", "namespace": "open", "action": "http_get_with_auth",
			"params": map[string]any{"url": "https://cap.example.net:444/p?q=SECRET-QUERY"}},
	}
	entry := e.parkAndList(t, "POST", "/v1/capabilities/execute", e.agentTok, body)
	if entry["use_action"] != "http_get_with_auth" || entry["destination"] != "cap.example.net:444" {
		t.Fatalf("secrets.use entry: %v", entry)
	}
	if strings.Contains(fmt.Sprint(entry), "SECRET-QUERY") {
		t.Fatalf("the query leaked into the entry: %v", entry)
	}
}

// A decoy and a missing name asked the same way give entries with the same
// shape (same keys, same action, same destination); only the operator-side
// decoy marker differs.
func TestApprovalRequestDestinationDoesNotSeparateDecoyFromMissing(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5})
	if err := e.stack.Vault.AddHoneytoken(t.Context(), "open", "decoy"); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"action": "http_get_with_auth", "agent": "bot", "purpose": "p",
		"params": map[string]any{"url": "https://api.example.com/x"}}
	missing := e.parkAndList(t, "POST", "/v1/secrets/open/missing/use", e.agentTok, body)
	decoy := e.parkAndList(t, "POST", "/v1/secrets/open/decoy/use", e.agentTok, body)
	if decoy["decoy"] != true || missing["decoy"] != nil {
		t.Fatalf("the operator's decoy marker: decoy entry %v, missing entry %v", decoy, missing)
	}
	for k, v := range missing {
		if _, ok := decoy[k]; !ok {
			t.Errorf("the decoy entry lacks %q", k)
		}
		switch k {
		case "request_id", "secret_name", "created_at", "expires_at", "expires_in": // times differ between two requests (RGT-510)
		default:
			if fmt.Sprint(decoy[k]) != fmt.Sprint(v) {
				t.Errorf("entry field %q differs: decoy %v, missing %v", k, decoy[k], v)
			}
		}
	}
	if decoy["destination"] != "api.example.com:443" || decoy["use_action"] != "http_get_with_auth" {
		t.Errorf("decoy entry: %v", decoy)
	}
}

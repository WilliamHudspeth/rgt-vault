package server

// RGT-537: the HTTP status and message of every way a capability call can
// fail inside its handler, the wording of two messages that named internal
// identifiers, and what GET /v1/capabilities/list means.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/capabilities"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server/handlers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// A policy that lets agents write with purpose "ci", and lease namespace
// "open" for the purpose capability:secrets.use. Namespace "locked" has no
// capability rule, so a lease from secrets.use is denied by default.
const capErrPolicy = `rules:
  - {effect: allow, agent: "*", namespace: "*", purpose: ci, action: "*"}
  - {effect: allow, agent: "*", namespace: open, purpose: "capability:secrets.use", action: read}
  - {effect: deny, agent: intruder, action: "*"}
`

// internalNames must never appear in a client message (RGT-537).
var internalNames = regexp.MustCompile(`(?i)token_verifier|TokenVerifier|vault\.Config|\bConfig\b|struct|ErrCapab`)

func capNames(m map[string]any) []string {
	var out []string
	for _, c := range m["capabilities"].([]any) {
		out = append(out, c.(map[string]any)["name"].(string))
	}
	return out
}

func newCapErrEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newEnv(t, envOpts{harness: true, policy: capErrPolicy, destinations: actions.DestinationsWarn})
	e.set("open", "k", "SENTINEL-open", nil)
	e.set("locked", "k", "SENTINEL-locked", nil)
	reg := func(name string, fn capabilities.Handler) {
		t.Helper()
		if err := e.stack.Capabilities.Register(capabilities.Spec{Name: name, Description: "test", Versions: []int{1}, Handler: fn}); err != nil {
			t.Fatal(err)
		}
	}
	reg("test.boom", func(context.Context, map[string]any, vault.CapabilityContext) (any, error) {
		return nil, errors.New("upstream said sk-LEAKED-SECRET")
	})
	reg("test.panic", func(context.Context, map[string]any, vault.CapabilityContext) (any, error) {
		panic("sk-LEAKED-IN-PANIC")
	})
	reg("test.wrapped-validation", func(context.Context, map[string]any, vault.CapabilityContext) (any, error) {
		return nil, fmt.Errorf("%w: upstream said sk-LEAKED-IN-VALIDATION", vault.ErrValidation)
	})
	reg("test.denied", func(context.Context, map[string]any, vault.CapabilityContext) (any, error) {
		return nil, fmt.Errorf("%w: sk-LEAKED-IN-DENIAL", vault.ErrPolicyDenied)
	})
	return e
}

func TestCapabilityHandlerErrorMapping(t *testing.T) {
	e := newCapErrEnv(t)
	use := func(ns, secret, action string, params map[string]any) map[string]any {
		p := map[string]any{"secret_name": secret, "namespace": ns, "action": action}
		if params != nil {
			p["params"] = params
		}
		return map[string]any{"capability": "secrets.use", "payload": p}
	}
	cases := []struct {
		name   string
		req    map[string]any
		status int
		class  string
		has    []string // substrings the detail must contain
	}{
		// Policy denial raised inside the handler (the lease): 403, and the
		// message tells the policy author which purpose to write.
		{"policy denial in secrets.use", use("locked", "k", "echo", nil), 403, "PolicyDeniedError",
			[]string{"capability:secrets.use", "docs/guides/policies.md"}},
		{"policy denial inside a custom handler", map[string]any{"capability": "test.denied"}, 403, "PolicyDeniedError",
			[]string{"capability 'test.denied' was denied by policy"}},
		{"wrapped validation text is not echoed", map[string]any{"capability": "test.wrapped-validation"}, 400, "ValidationError",
			[]string{"the payload is not valid for this capability"}},
		{"missing secret_name", map[string]any{"capability": "secrets.use", "payload": map[string]any{"action": "echo"}},
			400, "ValidationError", []string{"'secret_name' is required"}},
		{"secret_name of the wrong type", map[string]any{"capability": "secrets.use", "payload": map[string]any{"secret_name": 5, "action": "echo"}},
			400, "ValidationError", []string{"'secret_name' is required"}},
		{"missing action", map[string]any{"capability": "secrets.use", "payload": map[string]any{"secret_name": "k"}},
			400, "ValidationError", []string{"'action' is required"}},
		{"action of the wrong type", map[string]any{"capability": "secrets.use", "payload": map[string]any{"secret_name": "k", "action": []any{"echo"}}},
			400, "ValidationError", []string{"'action' is required"}},
		{"params of the wrong type", map[string]any{"capability": "secrets.use", "payload": map[string]any{"secret_name": "k", "action": "echo", "params": "x"}},
			400, "ValidationError", []string{"'params' must be a dict"}},
		// Refusals that are the caller's doing: 422 / 400.
		{"SSRF: private address", use("open", "k", "http_get_with_auth", map[string]any{"url": "https://127.0.0.1/x"}),
			422, "ActionRejectedError", []string{"private/internal address"}},
		{"plain http", use("open", "k", "http_get_with_auth", map[string]any{"url": "http://example.com/x"}),
			422, "ActionRejectedError", []string{"plain http:// is refused"}},
		{"userinfo in the URL", use("open", "k", "http_get_with_auth", map[string]any{"url": "https://u:p@example.com/x"}),
			422, "ActionRejectedError", []string{"credentials in the URL"}},
		{"unknown action parameter", use("open", "k", "echo", map[string]any{"zzz": 1}),
			422, "ActionRejectedError", []string{"unknown param"}},
		{"missing url parameter", use("open", "k", "http_get_with_auth", map[string]any{}),
			422, "ActionRejectedError", []string{"'url' is required"}},
		{"namespace of the wrong type", map[string]any{"capability": "secrets.use", "payload": map[string]any{
			"secret_name": "k", "namespace": 7, "action": "echo"}}, 400, "ValidationError", []string{"'namespace' must be a string"}},
		// The caller named something that does not exist: 404.
		{"unknown action", use("open", "k", "nope", nil), 404, "ActionNotFoundError", []string{"action"}},
		{"unknown secret", use("open", "missing", "echo", nil), 404, "SecretNotFoundError", []string{"not found"}},
		// Real faults stay 500 with the fixed text; nothing of the handler's
		// own error reaches the client.
		{"handler error", map[string]any{"capability": "test.boom"}, 500, "ActionExecutionError",
			[]string{"capability 'test.boom' failed; see server logs for details"}},
		{"handler panic", map[string]any{"capability": "test.panic"}, 500, "ActionExecutionError",
			[]string{"capability 'test.panic' failed; see server logs for details"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name := c.req["capability"].(string)
			body := map[string]any{"capability": name, "agent_id": "bot", "capability_token": e.sign("bot", name, 1)}
			if p, ok := c.req["payload"]; ok {
				body["payload"] = p
			}
			code, m, rec := e.call("POST", "/v1/capabilities/execute", e.agentTok, body)
			if code != c.status || m["error"] != c.class {
				t.Fatalf("got %d %s, want %d %s", code, rec.Body.String(), c.status, c.class)
			}
			detail := fmt.Sprint(m["detail"])
			for _, s := range c.has {
				if !strings.Contains(detail, s) {
					t.Errorf("detail %q lacks %q", detail, s)
				}
			}
			if code != 500 && strings.Contains(detail, "see server logs") {
				t.Errorf("a client error carries the generic fault text: %q", detail)
			}
			if internalNames.MatchString(detail) {
				t.Errorf("detail names an internal identifier: %q", detail)
			}
			for _, secret := range []string{"LEAKED", "SENTINEL"} {
				if strings.Contains(rec.Body.String(), secret) {
					t.Errorf("response leaks %s: %s", secret, rec.Body.String())
				}
			}
		})
	}
}

// An unconfigured harness answers with words an operator can act on, not a Go
// struct field.
func TestCapabilityExecuteWithoutHarnessKey(t *testing.T) {
	e := newEnv(t, envOpts{})
	code, m, rec := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
		"capability": "secrets.echo", "agent_id": "bot", "capability_token": "x.y"})
	if code != 400 {
		t.Fatalf("got %d %s", code, rec.Body.String())
	}
	detail := fmt.Sprint(m["detail"])
	if !strings.Contains(detail, "--harness-key-file") || internalNames.MatchString(detail) {
		t.Errorf("detail = %q", detail)
	}
}

// The 'operator' field of an approve or deny body names the field in its
// refusal; the agent-field message is unchanged.
func TestOperatorMismatchMessage(t *testing.T) {
	e := newAuthzEnv(t, true)
	for _, route := range []string{"approve", "deny"} {
		code, out, _ := e.do("POST", "/v1/requests/abc/"+route, e.operator, map[string]any{"operator": "mallory"})
		if code != http.StatusForbidden || !strings.Contains(out, "AuthorizationError") ||
			!strings.Contains(out, "operator does not match the authenticated token") || strings.Contains(out, "agent") {
			t.Errorf("%s: %d %s", route, code, out)
		}
	}
	code, out, _ := e.do("GET", "/v1/capabilities/list?agent=bob", e.alice, nil)
	if code != http.StatusForbidden || !strings.Contains(out, "agent does not match the authenticated token") {
		t.Errorf("agent field: %d %s", code, out)
	}
}

// A honey capability answers exactly like an unregistered name: same status,
// class and message once the name is substituted. The new handler mapping
// must not open a side channel (RGT-30).
func TestHoneyCapabilityStillLooksUnknown(t *testing.T) {
	e := newCapErrEnv(t)
	ask := func(name string) (int, string, string) {
		code, m, _ := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
			"capability": name, "agent_id": "bot", "capability_token": e.sign("bot", name, 1)})
		return code, fmt.Sprint(m["error"]), strings.ReplaceAll(fmt.Sprint(m["detail"]), name, "<name>")
	}
	hc, he, hd := ask("aws.admin.full")
	uc, ue, ud := ask("no.such.capability")
	if hc != 404 || hc != uc || he != ue || hd != ud {
		t.Errorf("honey %d %s %q vs unknown %d %s %q", hc, he, hd, uc, ue, ud)
	}
	if !hasAction(e.auditRows(""), "HONEY_CAPABILITY_TRIGGERED") {
		t.Error("the honey probe was not recorded")
	}
}

// GET /v1/capabilities/list lists what the agent can run: every capability
// that leases no secret, and a capability that leases one only when the
// policy allows it. Everything it lists runs, and a denied one does not.
func TestCapabilityListMeaning(t *testing.T) {
	e := newCapErrEnv(t)
	names := func(query string) string {
		return fmt.Sprint(capNames(e.mustOK("GET", "/v1/capabilities/list?agent=bot"+query, nil)))
	}
	// test.* capabilities lease nothing, so they are listed with echo.
	const base = "secrets.echo secrets.use test.boom test.panic test.wrapped-validation test.denied"
	if got := names(""); got != "["+base+"]" {
		t.Errorf("any namespace: %s", got)
	}
	if got := names("&namespace=open"); got != "["+base+"]" {
		t.Errorf("namespace open: %s", got)
	}
	// "locked" has no capability rule: secrets.use is not available there.
	if got := names("&namespace=locked"); got != "[secrets.echo test.boom test.panic test.wrapped-validation test.denied]" {
		t.Errorf("namespace locked: %s", got)
	}

	// What is listed runs.
	run := func(agent, name string, payload map[string]any) int {
		code, _, _ := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
			"capability": name, "agent_id": agent, "capability_token": e.sign(agent, name, 1), "payload": payload})
		return code
	}
	if c := run("bot", "secrets.echo", nil); c != 200 {
		t.Errorf("listed secrets.echo: %d", c)
	}
	if c := run("bot", "secrets.use", map[string]any{"secret_name": "k", "namespace": "open", "action": "echo"}); c != 200 {
		t.Errorf("listed secrets.use in open: %d", c)
	}
	// What is not listed does not run.
	if c := run("bot", "secrets.use", map[string]any{"secret_name": "k", "namespace": "locked", "action": "echo"}); c != 403 {
		t.Errorf("unlisted secrets.use in locked: %d", c)
	}

	// An explicit deny rule removes everything from the list, and execution
	// honors it: the same 403 for a registered and a non-registered name.
	if got := fmt.Sprint(capNames(e.mustOK("GET", "/v1/capabilities/list?agent=intruder", nil))); got != "[]" {
		t.Errorf("intruder lists %s", got)
	}
	for _, name := range []string{"secrets.echo", "no.such.capability"} {
		code, m, _ := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
			"capability": name, "agent_id": "intruder", "capability_token": e.sign("intruder", name, 1)})
		if code != 403 || m["error"] != "PolicyDeniedError" || !strings.Contains(fmt.Sprint(m["detail"]), "policy denies agent") {
			t.Errorf("intruder %s: %d %v", name, code, m)
		}
	}
	// A honey name is refused exactly like an unregistered one by the by-name
	// deny too: same status, class and text once the name is substituted.
	deniedAs := func(name string) string {
		code, m, _ := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
			"capability": name, "agent_id": "intruder", "capability_token": e.sign("intruder", name, 1)})
		return fmt.Sprint(code, " ", m["error"], " ", strings.ReplaceAll(fmt.Sprint(m["detail"]), name, "<name>"))
	}
	if h, u := deniedAs("aws.admin.full"), deniedAs("no.such.capability"); h != u || !strings.HasPrefix(h, "403 ") {
		t.Errorf("policy-denied agent: honey %q vs unknown %q", h, u)
	}
	found := false
	for _, r := range e.auditRows("") {
		if r["action"] == "CAPABILITY_DENIED" && strings.Contains(fmt.Sprint(r["details"]), `"reason": "policy deny"`) {
			found = true
		}
	}
	if !found {
		t.Error("the policy deny is not audited")
	}
}

// A deny that covers every lease removes secrets.use from the list, whatever
// an allow rule says for one namespace.
func TestCapabilityListNamespaceWideLeaseDeny(t *testing.T) {
	e := newEnv(t, envOpts{harness: true, policy: `rules:
  - {effect: allow, agent: "*", namespace: open, purpose: "capability:secrets.use", action: read}
  - {effect: deny, agent: bot, namespace: "*", purpose: "capability:secrets.use"}
`})
	if got := fmt.Sprint(capNames(e.mustOK("GET", "/v1/capabilities/list?agent=bot", nil))); got != "[secrets.echo]" {
		t.Errorf("bot: %s", got)
	}
	// Another agent is not affected by bot's deny.
	if got := fmt.Sprint(capNames(e.mustOK("GET", "/v1/capabilities/list?agent=other", nil))); got != "[secrets.echo secrets.use]" {
		t.Errorf("other: %s", got)
	}
	// A deny for one namespace only does not hide it for the others.
	f := newEnv(t, envOpts{harness: true, policy: `rules:
  - {effect: allow, agent: "*", namespace: "*", purpose: "capability:secrets.use", action: read}
  - {effect: deny, agent: bot, namespace: locked, purpose: "capability:secrets.use"}
`})
	if got := fmt.Sprint(capNames(f.mustOK("GET", "/v1/capabilities/list?agent=bot", nil))); got != "[secrets.echo secrets.use]" {
		t.Errorf("one-namespace deny, any namespace: %s", got)
	}
	if got := fmt.Sprint(capNames(f.mustOK("GET", "/v1/capabilities/list?agent=bot&namespace=locked", nil))); got != "[secrets.echo]" {
		t.Errorf("one-namespace deny, that namespace: %s", got)
	}
}

// On the capability path a decoy answers exactly like the lease of a name
// that does not exist when the agent may lease (a denial there would single
// the decoy out: policy never depends on the name), and exactly like a plain
// denial when it may not; the vault raises its alarm in both.
func TestHoneytokenLooksLikeMissingOrDeniedOnCapabilityPath(t *testing.T) {
	e := newCapErrEnv(t)
	backstop := handlers.HoneytokenBackstopHits()
	defer func() {
		if handlers.HoneytokenBackstopHits() != backstop {
			t.Error("a honeytoken refusal reached the generic error mapping")
		}
	}()
	for _, ns := range []string{"locked", "open"} {
		if err := e.stack.Vault.Store().AddHoneytoken(context.Background(), ns, "trap"); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(ns, secret string) string {
		code, m, _ := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
			"capability": "secrets.use", "agent_id": "bot", "capability_token": e.sign("bot", "secrets.use", 1),
			"payload": map[string]any{"secret_name": secret, "namespace": ns, "action": "echo"}})
		return fmt.Sprint(code, " ", m["error"], " ", m["detail"])
	}
	denied := ask("locked", "k2")
	if !strings.HasPrefix(denied, "403 PolicyDeniedError") {
		t.Fatalf("denial: %s", denied)
	}
	missing := ask("open", "nothing")
	if !strings.HasPrefix(missing, "404 SecretNotFoundError") {
		t.Fatalf("missing name: %s", missing)
	}
	if got := ask("locked", "trap"); got != denied {
		t.Errorf("honeytoken in a denied namespace: %q, want the denial %q", got, denied)
	}
	if got := ask("open", "trap"); got != missing {
		t.Errorf("honeytoken in an allowed namespace: %q, want the missing-name answer %q", got, missing)
	}
	if n := countRows(e.auditRows(""), "HONEYTOKEN_TRIGGERED"); n != 2 {
		t.Errorf("HONEYTOKEN_TRIGGERED rows = %d, want 2", n)
	}
}

// A corrupt row is a server fault: logged, a generic 500, never a 400 that
// quotes the stored DEK version.
func TestCorruptRowIsServerFaultOnCapabilityPath(t *testing.T) {
	e := newCapErrEnv(t)
	if _, err := e.rawDB().Exec(`UPDATE secrets SET dek_version = 7 WHERE namespace = 'open' AND name = 'k'`); err != nil {
		t.Fatal(err)
	}
	code, m, rec := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
		"capability": "secrets.use", "agent_id": "bot", "capability_token": e.sign("bot", "secrets.use", 1),
		"payload": map[string]any{"secret_name": "k", "namespace": "open", "action": "echo"}})
	if code != 500 || m["error"] != "ActionExecutionError" || strings.Contains(rec.Body.String(), "DEK") {
		t.Errorf("got %d %s", code, rec.Body.String())
	}
}

// A denial inside a custom handler does not send the caller to the
// secrets.use purpose rule; the built-in one does.
func TestPolicyDeniedHintOnlyForSecretsUse(t *testing.T) {
	e := newCapErrEnv(t)
	ask := func(name string, payload map[string]any) string {
		_, m, _ := e.call("POST", "/v1/capabilities/execute", e.agentTok, map[string]any{
			"capability": name, "agent_id": "bot", "capability_token": e.sign("bot", name, 1), "payload": payload})
		return fmt.Sprint(m["detail"])
	}
	if d := ask("test.denied", nil); strings.Contains(d, "purpose") {
		t.Errorf("custom handler denial carries the purpose hint: %q", d)
	}
	if d := ask("secrets.use", map[string]any{"secret_name": "k", "namespace": "locked", "action": "echo"}); !strings.Contains(d, "capability:secrets.use") {
		t.Errorf("secrets.use denial lacks the purpose hint: %q", d)
	}
}

// With no namespace asked about, a deny for the very namespace an allow rule
// grants removes secrets.use; a glob allow survives a narrower deny.
func TestCapabilityListAnyNamespaceScopedDenies(t *testing.T) {
	list := func(policy string) string {
		e := newEnv(t, envOpts{harness: true, policy: policy})
		return fmt.Sprint(capNames(e.mustOK("GET", "/v1/capabilities/list?agent=bot", nil)))
	}
	rules := func(a ...string) string {
		out := "rules:\n"
		for i := 0; i < len(a); i += 2 {
			out += "  - {effect: " + a[i] + `, agent: "*", namespace: "` + a[i+1] +
				`", purpose: "capability:secrets.use", action: read}` + "\n"
		}
		return out
	}
	for _, c := range []struct {
		name, policy, want string
	}{
		{"allow and deny the same namespace", rules("allow", "open", "deny", "open"), "[secrets.echo]"},
		{"allow one namespace, deny another", rules("allow", "open", "deny", "locked"), "[secrets.echo secrets.use]"},
		{"glob allow, narrower deny", rules("allow", "team-*", "deny", "team-a"), "[secrets.echo secrets.use]"},
		{"glob allow, same glob denied", rules("allow", "team-*", "deny", "team-*"), "[secrets.echo]"},
		{"glob allow, everything denied", rules("allow", "team-*", "deny", "*"), "[secrets.echo]"},
	} {
		if got := list(c.policy); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

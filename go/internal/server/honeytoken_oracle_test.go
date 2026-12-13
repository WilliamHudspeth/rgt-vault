package server

// RGT-555 / RGT-548: a honeytoken must not be an oracle. On every route that
// takes a secret name, a hit answers exactly like the route's own refusal
// (same status, error class, message and headers; only the incident id
// differs), while the vault still writes HONEYTOKEN_TRIGGERED. And a decoy is
// tripped by every one of those routes, not only by the reads.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// Agents may do anything in "open" and nothing in "locked".
const honeyPolicy = `rules:
  - {effect: allow, agent: "*", namespace: open, purpose: "*", action: "*"}
`

type honeyRoute struct {
	name string
	// call performs the request for (ns, name) as agent bot.
	call func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder)
	// denied is the vault's own denial for the same operation.
	denied func(ns, name string) error
	// hidden: a decoy can be made to answer like a missing name. A set cannot
	// (it would have to store the decoy): it keeps the refusal.
	hidden bool
}

func honeyRoutes() []honeyRoute {
	return []honeyRoute{
		{"lease", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets/"+ns+"/"+name+"/lease", e.agentTok, map[string]any{"agent": "bot", "purpose": "p"})
		}, func(ns, name string) error { return vault.ReadDenied("bot", name, ns, "p") }, true},
		{"use", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets/"+ns+"/"+name+"/use", e.agentTok,
				map[string]any{"action": "echo", "agent": "bot", "purpose": "p"})
		}, func(ns, name string) error { return vault.ReadDenied("bot", name, ns, "p") }, true},
		{"set", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets", e.agentTok,
				map[string]any{"name": name, "value": "x", "namespace": ns, "agent": "bot", "purpose": "p"})
		}, func(ns, name string) error { return vault.WriteDenied("bot", name, ns, "p") }, false},
		{"revoke", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets/"+ns+"/"+name+"/revoke?agent=bot", e.agentTok, nil)
		}, func(string, string) error { return vault.RevokeDenied() }, true},
		{"fingerprint", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("GET", "/v1/secrets/"+ns+"/"+name, e.agentTok, nil)
		}, nil, true},
	}
}

// stripID drops the incident id and the secret name from an answer, so that
// the answers for two names compare equal when they are the same answer.
func stripID(m map[string]any, names ...string) string {
	c := map[string]any{}
	for k, v := range m {
		if k == "incident_id" {
			continue
		}
		if s, ok := v.(string); ok {
			for _, n := range names {
				s = strings.ReplaceAll(s, n, "NAME")
			}
			v = s
		}
		c[k] = v
	}
	return fmt.Sprint(c)
}

func headersOf(rec *httptest.ResponseRecorder) string {
	return fmt.Sprint(rec.Header())
}

// RGT-555, RGT-548: on every route that takes a secret name,
//   - a decoy in a namespace the agent may NOT use answers byte for byte like
//     a plain policy denial of the route (the route's own, same headers);
//   - a decoy in a namespace the agent MAY use answers byte for byte like a
//     name that does not exist (policy decisions never depend on the name, so
//     a 403 here would single the decoy out), except set, which cannot hide
//     it (it would have to store it) and keeps the denial text;
//   - the wire trips every time, whatever the policy says.
func TestHoneytokenAnswersLikeMissingOrDeniedOnEveryRoute(t *testing.T) {
	for _, rt := range honeyRoutes() {
		t.Run(rt.name, func(t *testing.T) {
			e := newEnv(t, envOpts{policy: honeyPolicy})
			trips := func() int { return countRows(e.auditRows(""), "HONEYTOKEN_TRIGGERED") }

			// References: a name nobody registered, in the denied and in the
			// allowed namespace.
			dCode, dBody, dRec := rt.call(e, "locked", "ref")
			mCode, mBody, mRec := rt.call(e, "open", "ref")
			if trips() != 0 {
				t.Fatal("a plain request tripped the wire")
			}
			if rt.name != "fingerprint" && (dCode != http.StatusForbidden || dBody["error"] != "PolicyDeniedError") {
				t.Fatalf("reference refusal: %d %v", dCode, dBody)
			}
			if rt.name == "fingerprint" && dCode != http.StatusNotFound {
				t.Fatalf("reference refusal: %d %v", dCode, dBody)
			}
			for _, ns := range []string{"locked", "open"} {
				if err := e.stack.Vault.AddHoneytoken(t.Context(), ns, "decoy"); err != nil {
					t.Fatal(err)
				}
			}

			// Denied namespace: the denial, exactly.
			code, body, rec := rt.call(e, "locked", "decoy")
			if code != dCode || stripID(body, "decoy") != stripID(dBody, "ref") || headersOf(rec) != headersOf(dRec) {
				t.Errorf("decoy in a denied namespace:\n  %d %s %s\ndenial:\n  %d %s %s", code, stripID(body, "decoy"), headersOf(rec), dCode, stripID(dBody, "ref"), headersOf(dRec))
			}
			if n := trips(); n != 1 {
				t.Errorf("HONEYTOKEN_TRIGGERED rows after a hit in a denied namespace: %d, want 1", n)
			}

			// Allowed namespace.
			code, body, rec = rt.call(e, "open", "decoy")
			if rt.hidden {
				if code != mCode || stripID(body, "decoy") != stripID(mBody, "ref") || headersOf(rec) != headersOf(mRec) {
					t.Errorf("decoy in an allowed namespace:\n  %d %s\nmissing name:\n  %d %s", code, stripID(body, "decoy"), mCode, stripID(mBody, "ref"))
				}
			} else {
				want := rt.denied("open", "decoy").Error()
				if code != http.StatusForbidden || body["error"] != "PolicyDeniedError" || body["detail"] != want {
					t.Errorf("decoy in an allowed namespace: %d %v, want 403 PolicyDeniedError %q", code, body, want)
				}
			}
			if n := trips(); n != 2 {
				t.Errorf("HONEYTOKEN_TRIGGERED rows after the second hit: %d, want 2", n)
			}
			if strings.Contains(strings.ToLower(rec.Body.String()), "honeytoken") {
				t.Errorf("response names the honeytoken: %s", rec.Body.String())
			}
		})
	}
}

// A name nothing registered must not look like a decoy: the references above
// are real misses, so check them against the shape a decoy would have had.
func TestMissingNameAnswersAreWhatTheDocsSay(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy})
	for rt, want := range map[string]string{
		"lease": "404 SecretNotFoundError", "use": "404 SecretNotFoundError", "fingerprint": "404 SecretNotFoundError",
		"revoke": "200 ",
	} {
		for _, r := range honeyRoutes() {
			if r.name != rt {
				continue
			}
			code, m, _ := r.call(e, "open", "nothing")
			got := fmt.Sprint(code, " ", func() string { s, _ := m["error"].(string); return s }())
			if got != want {
				t.Errorf("%s of a missing name: %q, want %q", rt, got, want)
			}
		}
	}
}

// Nothing is changed by a hit: no secret appears under a decoy's name, and a
// real secret next to it is untouched.
func TestHoneytokenHitChangesNothing(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy})
	e.set("open", "real", "v1", map[string]any{"purpose": "p"})
	if err := e.stack.Vault.AddHoneytoken(t.Context(), "open", "decoy"); err != nil {
		t.Fatal(err)
	}
	for _, rt := range honeyRoutes() {
		rt.call(e, "open", "decoy")
	}
	if c, _, _ := e.call("GET", "/v1/secrets/open/decoy", e.agentTok, nil); c != http.StatusNotFound {
		t.Fatalf("fingerprint of the decoy after the hits: %d", c)
	}
	list := e.mustOK("GET", "/v1/secrets?namespace=open&agent=bot&purpose=p", nil)
	if s := fmt.Sprint(list); strings.Contains(s, "decoy") {
		t.Fatalf("the decoy is listed: %s", s)
	}
	if m := e.mustOK("POST", "/v1/secrets/open/real/lease", map[string]any{"agent": "bot", "purpose": "p"}); m["value"] != "v1" {
		t.Fatalf("real secret disturbed: %v", m)
	}
}

// With approval required for set and revoke: a decoy set is refused at once
// like a policy denial (never parked); a decoy revoke is parked exactly like
// the revoke of a missing name (an instant answer would single it out), but
// the wire trips at once, before the operator is asked.
func TestHoneytokenWithApprovalRequired(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, approvalTTL: 1})
	// newEnv builds its handler without gated operations: rebuild it with set
	// and revoke waiting for approval, as `serve --require-approval` does.
	h, err := New(Config{
		Vault: e.stack.Vault, AgentTokens: auth.NewTokenStore(filepath.Join(e.dir, "agent.token")),
		LegacyPrivilegedRoutes: true, Broker: e.stack.Broker, Actions: e.stack.Actions,
		Capabilities: e.stack.Capabilities, GatedOps: []approval.GatedOp{approval.OpSet, approval.OpRevoke},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	if err := e.stack.Vault.AddHoneytoken(t.Context(), "open", "decoy"); err != nil {
		t.Fatal(err)
	}
	routes := map[string]honeyRoute{}
	for _, rt := range honeyRoutes() {
		routes[rt.name] = rt
	}
	// Control: a real set is parked and, unanswered, denied by the timeout.
	if _, b, _ := routes["set"].call(e, "open", "real"); !strings.Contains(fmt.Sprint(b["detail"]), "approval timed out") {
		t.Fatalf("control: a real name was not parked for approval: %v", b)
	}
	// Set: refused at once, not parked.
	code, body, _ := routes["set"].call(e, "open", "decoy")
	if code != http.StatusForbidden || body["error"] != "PolicyDeniedError" || strings.Contains(fmt.Sprint(body["detail"]), "approval") {
		t.Errorf("set of a decoy: %d %v", code, body)
	}
	// Revoke: parked and timed out, the answer of a missing name.
	_, missing, _ := routes["revoke"].call(e, "open", "nothing")
	code, body, _ = routes["revoke"].call(e, "open", "decoy")
	if code != http.StatusForbidden || stripID(body, "decoy") != stripID(missing, "nothing") ||
		!strings.Contains(fmt.Sprint(body["detail"]), "approval timed out") {
		t.Errorf("revoke of a decoy: %d %v, missing name: %v", code, body, missing)
	}
	if n := countRows(e.auditRows(""), "HONEYTOKEN_TRIGGERED"); n != 2 {
		t.Errorf("HONEYTOKEN_TRIGGERED rows: %d, want 2", n)
	}
}

// RGT-548: the kill switch must not blind the wire for set and revoke either:
// a decoy touched by a write or a revoke while the vault is frozen writes the
// same HONEYTOKEN_TRIGGERED row, and the caller gets the same 503 as any
// frozen request.
func TestFreezeHoneytokenTripsOnSetAndRevoke(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	f.freeze()
	c, m, _ := f.do("POST", "/v1/secrets", f.alice, map[string]any{"name": "decoy", "value": "x", "namespace": "prod", "purpose": "ci"})
	wantFrozen(t, "set over a decoy", c, m)
	c, m, _ = f.do("POST", "/v1/secrets/prod/decoy/revoke", f.alice, nil)
	wantFrozen(t, "revoke of a decoy", c, m)
	// A real name while frozen trips nothing.
	c, m, _ = f.do("POST", "/v1/secrets", f.alice, map[string]any{"name": "real", "value": "x", "namespace": "prod"})
	wantFrozen(t, "set of a real name", c, m)
	c, m, _ = f.do("POST", "/v1/secrets/prod/real/revoke", f.alice, nil)
	wantFrozen(t, "revoke of a real name", c, m)

	rows := f.rows("HONEYTOKEN_TRIGGERED")
	if len(rows) != 2 {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows while frozen: %+v", rows)
	}
	want := []string{`"purpose": "ci"`, `"purpose": "revoke"`}
	for i, r := range rows {
		if r.secret != "decoy" || !strings.Contains(r.details, `"severity": "critical"`) || !strings.Contains(r.details, `"agent": "alice"`) ||
			!strings.Contains(r.details, want[i]) {
			t.Errorf("row %d: %+v", i, r)
		}
	}
}

// RGT-548 (review LOW-1): with per-agent tokens the fingerprint route answers
// the ABAC 404 before the vault is asked. A decoy probed from a namespace the
// agent may not read must still trip the wire, and the answer must not change
// by a byte.
func TestFingerprintOfDecoyInDeniedNamespaceTrips(t *testing.T) {
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) {
		o.PolicyFile = writeFile(t, filepath.Join(t.TempDir(), "p.yaml"),
			"rules:\n  - {effect: allow, agent: \"*\", namespace: open, purpose: \"*\", action: \"*\"}\n")
	})
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "locked", "decoy"); err != nil {
		t.Fatal(err)
	}
	c1, m1, r1 := f.do("GET", "/v1/secrets/locked/other", f.alice, nil)
	if n := len(f.rows("HONEYTOKEN_TRIGGERED")); n != 0 {
		t.Fatalf("a plain name tripped the wire %d times", n)
	}
	c2, m2, r2 := f.do("GET", "/v1/secrets/locked/decoy", f.alice, nil)
	if c1 != c2 || stripID(m1, "other") != stripID(m2, "decoy") || fmt.Sprint(r1) != fmt.Sprint(r2) {
		t.Fatalf("decoy %d %v / plain %d %v", c2, m2, c1, m1)
	}
	rows := f.rows("HONEYTOKEN_TRIGGERED")
	if len(rows) != 1 || rows[0].secret != "decoy" || !strings.Contains(rows[0].details, `"purpose": "fingerprint"`) ||
		!strings.Contains(rows[0].details, `"agent": "alice"`) {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows: %+v", rows)
	}
}

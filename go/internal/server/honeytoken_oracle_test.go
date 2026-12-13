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
	"time"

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

// With approval required for set and revoke, a decoy is parked exactly like
// any other name (an instant answer would single it out): the wire trips at
// once, the operator sees the entry flagged as a decoy (and the agent sees
// nothing of that), and after approval a decoy set is still refused and a
// decoy revoke is a no-op, with no second HONEYTOKEN_TRIGGERED row.
func TestHoneytokenWithApprovalRequired(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 3})
	// newEnv builds its handler without gated operations: rebuild it with set
	// and revoke waiting for approval, as `serve --require-approval` does.
	h, err := New(Config{
		Vault: e.stack.Vault, AgentTokens: auth.NewTokenStore(filepath.Join(e.dir, "agent.token")),
		OperatorTokens:         auth.NewTokenStore(filepath.Join(e.dir, "operator.token")),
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
	trips := func() int { return countRows(e.auditRows(""), "HONEYTOKEN_TRIGGERED") }

	// Unanswered, a decoy set and revoke time out like a real name's.
	for _, name := range []string{"set", "revoke"} {
		_, real, _ := routes[name].call(e, "open", "real")
		code, body, _ := routes[name].call(e, "open", "decoy")
		if code != http.StatusForbidden || !strings.Contains(fmt.Sprint(body["detail"]), "approval timed out") ||
			stripID(body, "decoy") != stripID(real, "real") {
			t.Errorf("%s of a decoy: %d %v, real name: %v", name, code, body, real)
		}
	}
	if n := trips(); n != 2 {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows after two parked decoys: %d, want 2", n)
	}

	// An operator answers: the decoy entry is flagged for the operator only.
	for _, name := range []string{"set", "revoke"} {
		type result struct {
			code int
			body map[string]any
		}
		decoyRes, realRes := make(chan result, 1), make(chan result, 1)
		go func() { c, b, _ := routes[name].call(e, "open", "decoy"); decoyRes <- result{c, b} }()
		go func() { c, b, _ := routes[name].call(e, "open", "real"); realRes <- result{c, b} }()
		var seen map[string]map[string]any
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			_, m, _ := e.call("GET", "/v1/requests", e.opTok, nil)
			list, _ := m["requests"].([]any)
			seen = map[string]map[string]any{}
			for _, x := range list {
				r := x.(map[string]any)
				seen[fmt.Sprint(r["secret_name"])] = r
			}
			if len(seen) == 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(seen) != 2 {
			t.Fatalf("%s: queue has %d entries, want 2", name, len(seen))
		}
		if seen["decoy"]["decoy"] != true || seen["real"]["decoy"] != nil {
			t.Errorf("%s: operator view: decoy entry %v, real entry %v", name, seen["decoy"], seen["real"])
		}
		for k := range seen["real"] {
			if _, ok := seen["decoy"][k]; !ok {
				t.Errorf("%s: the decoy entry lacks %q", name, k)
			}
		}
		before := trips()
		for _, r := range seen {
			if c, m, _ := e.call("POST", "/v1/requests/"+fmt.Sprint(r["request_id"])+"/approve", e.opTok, map[string]any{}); c != 200 {
				t.Fatalf("approve: %d %v", c, m)
			}
		}
		d, rl := <-decoyRes, <-realRes
		if rl.code != 200 {
			t.Errorf("%s of a real name after approval: %d %v", name, rl.code, rl.body)
		}
		switch name {
		case "set": // refused after approval: nothing can be stored under a decoy name
			if d.code != 403 || d.body["detail"] != vault.WriteDenied("bot", "decoy", "open", "p").Error() {
				t.Errorf("approved set of a decoy: %d %v", d.code, d.body)
			}
		case "revoke": // the answer of a missing name
			if d.code != 200 || stripID(d.body, "decoy") != stripID(rl.body, "real") {
				t.Errorf("approved revoke of a decoy: %d %v, real %v", d.code, d.body, rl.body)
			}
		}
		if n := trips() - before; n != 0 {
			t.Errorf("%s: the approved decoy request wrote %d more HONEYTOKEN_TRIGGERED rows, want 0 (tripped when parked)", name, n)
		}
	}
	if n := trips(); n != 4 {
		t.Errorf("HONEYTOKEN_TRIGGERED rows in total: %d, want 4 (one per parked decoy request)", n)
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

// RGT-548 review (LOW-2): a touch of a decoy raises a security event (the
// serve log's "security event HONEYTOKEN_TRIGGERED"), not only an audit row:
// once per agent and decoy per window, with the same detail rules as the other
// events. While frozen the freeze gate raises its own (with the token and
// address), so the vault's is off and the operator gets one, not two.
func TestHoneytokenRaisesASecurityEvent(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		f.do("POST", "/v1/secrets/prod/decoy/use", f.alice, map[string]any{"action": "echo", "purpose": "p"})
	}
	if n := f.notes.count("HONEYTOKEN_TRIGGERED"); n != 1 {
		t.Fatalf("events for three touches in one window: %d, want 1 (coalesced)", n)
	}
	f.notes.mu.Lock()
	ev := f.notes.events[0]
	f.notes.mu.Unlock()
	if ev.Agent != "alice" || !strings.Contains(ev.Detail, "prod/decoy") || strings.Contains(strings.ToLower(ev.Detail), "value") {
		t.Fatalf("event: %+v", ev)
	}
	// Another decoy is its own key.
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "prod", "decoy2"); err != nil {
		t.Fatal(err)
	}
	f.do("GET", "/v1/secrets/prod/decoy2", f.alice, nil)
	if n := f.notes.count("HONEYTOKEN_TRIGGERED"); n != 2 {
		t.Fatalf("events after a second decoy: %d, want 2", n)
	}
	f.freeze()
	f.do("GET", "/v1/secrets/prod/decoy", f.alice, nil)
	if n := f.notes.count("HONEYTOKEN_TRIGGERED"); n != 2 {
		t.Fatalf("the vault alerted while frozen too: %d", n)
	}
	if n := f.h2Env.notes.count("HONEYTOKEN_TRIGGERED"); n != 1 {
		t.Fatalf("the freeze gate's own event: %d, want 1", n)
	}
}

package server

// RGT-555 / RGT-548: a honeytoken must not be an oracle. On every route that
// takes a secret name, a hit answers exactly like the route's own refusal
// (same status, error class, message and headers; only the incident id
// differs), while the vault still writes HONEYTOKEN_TRIGGERED. And a decoy is
// tripped by every one of those routes, not only by the reads.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server/handlers"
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
			backstop := handlers.HoneytokenBackstopHits()
			defer func() {
				if n := handlers.HoneytokenBackstopHits() - backstop; n != 0 {
					t.Errorf("%s: %d honeytoken refusals reached the generic error mapping (a route must answer its own)", rt.name, n)
				}
			}()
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

// RGT-548 review (LOW-1): a fingerprint probe is attributed to the caller:
// two agents touching the same decoy in one window are two alerts and two rows,
// each naming its own agent (they were both "system", and coalesced into one).
func TestFingerprintOfDecoyIsAttributedToTheCaller(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	bob, _, err := f.store.Mint(auth.MintOptions{Agent: "bob", Scopes: []auth.Scope{auth.ScopeAgent}})
	if err != nil {
		t.Fatal(err)
	}
	f.do("GET", "/v1/secrets/prod/decoy", f.alice, nil)
	f.do("GET", "/v1/secrets/prod/decoy", bob, nil)
	f.notes.mu.Lock()
	evs := append([]approval.Event(nil), f.notes.events...)
	f.notes.mu.Unlock()
	if len(evs) != 2 || evs[0].Agent != "alice" || evs[1].Agent != "bob" {
		t.Fatalf("events: %+v", evs)
	}
	rows := f.rows("HONEYTOKEN_TRIGGERED")
	if len(rows) != 2 || !strings.Contains(rows[0].details, `"agent": "alice"`) || !strings.Contains(rows[1].details, `"agent": "bob"`) {
		t.Fatalf("rows: %+v", rows)
	}
}

// The alerter's table is bounded (review LOW-3): with a caller that can claim
// any number of agent names, every touch is still alerted, none of them scans
// a full table, and the same agent and decoy inside one window are coalesced
// with the count reported on the next touch after the window.
func TestHoneytokenAlerterIsBounded(t *testing.T) {
	var events []approval.Event
	now := time.Unix(1_700_000_000, 0)
	a := newHoneytokenAlerterAt(approval.NotifierFunc(func(_ context.Context, e approval.Event) { events = append(events, e) }),
		func() time.Time { return now })
	trip := func(agent string) {
		a(context.Background(), vault.HoneytokenTrip{Namespace: "ns", Name: "decoy", Agent: agent, Purpose: "p"})
	}
	// Coalescing and the suppressed count.
	trip("alice")
	trip("alice")
	trip("alice")
	if len(events) != 1 {
		t.Fatalf("events in one window: %d, want 1", len(events))
	}
	now = now.Add(honeytokenAlertWindow + time.Second)
	trip("alice")
	if len(events) != 2 || !strings.Contains(events[1].Detail, "2 more suppressed") {
		t.Fatalf("after the window: %+v", events)
	}
	// 40,000 distinct agents in one window: all alerted, and fast (the table
	// was swept on every touch once full: 10 s for this loop).
	events = events[:0]
	start := time.Now()
	for i := 0; i < 40000; i++ {
		trip("agent-" + strconv.Itoa(i) + strings.Repeat("x", 100))
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("40,000 distinct agents took %v", el)
	}
	if len(events) != 40000 {
		t.Errorf("events: %d, want one per distinct agent", len(events))
	}
	// The table did not keep growing: a key remembered early is still
	// coalesced, one that arrived after the table was full was never stored,
	// so its repeat is alerted again (never lose an alert).
	trip("agent-0" + strings.Repeat("x", 100))
	if len(events) != 40000 {
		t.Errorf("a remembered key was alerted twice in a window")
	}
	trip("agent-39999" + strings.Repeat("x", 100))
	if len(events) != 40001 {
		t.Errorf("a key that arrived after the table was full was not alerted on repeat")
	}
}

// Every request is audited in the same way whether it names a decoy or any
// other name: the same rows, except that the one row a refusal or a missing
// lookup writes (POLICY_DENIED, GET_SECRET_FAILED, REVOKE_SECRET, AUTHZ_DENIED)
// is HONEYTOKEN_TRIGGERED for a decoy, never in addition to it (review: the
// extra POLICY_DENIED row on a denied decoy was untested).
func TestHoneytokenWritesTheSameRowsAsAnyName(t *testing.T) {
	stand := map[string]bool{"POLICY_DENIED": true, "GET_SECRET_FAILED": true, "REVOKE_SECRET": true, "AUTHZ_DENIED": true}
	shape := func(actions []string) string {
		var out []string
		n := 0
		for _, a := range actions {
			if a == "HONEYTOKEN_TRIGGERED" || stand[a] {
				a = "ROW"
				n++
			}
			out = append(out, a)
		}
		sort.Strings(out)
		return fmt.Sprint(n, out)
	}
	delta := func(e *testEnv, call func()) []string {
		before := len(e.auditRows(""))
		call()
		rows := e.auditRows("")
		var out []string
		for _, r := range rows[:len(rows)-before] {
			out = append(out, fmt.Sprint(r["action"]))
		}
		return out
	}
	for _, rt := range honeyRoutes() {
		if rt.name == "set" {
			continue
		}
		for _, ns := range []string{"open", "locked"} {
			t.Run(rt.name+"/"+ns, func(t *testing.T) {
				e := newEnv(t, envOpts{policy: honeyPolicy})
				if err := e.stack.Vault.AddHoneytoken(t.Context(), ns, "decoy"); err != nil {
					t.Fatal(err)
				}
				plain := delta(e, func() { rt.call(e, ns, "plain") })
				decoy := delta(e, func() { rt.call(e, ns, "decoy") })
				if shape(decoy) != shape(plain) {
					t.Errorf("decoy wrote %v, a plain name writes %v", decoy, plain)
				}
				if countHoneyActions(decoy) != 1 {
					t.Errorf("decoy rows %v: want exactly one HONEYTOKEN_TRIGGERED", decoy)
				}
			})
		}
	}
	// Per-agent tokens: the fingerprint route's own ABAC refusal.
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) {
		o.PolicyFile = writeFile(t, filepath.Join(t.TempDir(), "p.yaml"),
			"rules:\n  - {effect: allow, agent: \"*\", namespace: open, purpose: \"*\", action: \"*\"}\n")
	})
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "locked", "decoy"); err != nil {
		t.Fatal(err)
	}
	count := func(path string) []string {
		before := len(f.audit())
		f.do("GET", path, f.alice, nil)
		var out []string
		for _, r := range f.audit()[before:] {
			out = append(out, r.action)
		}
		return out
	}
	plain, decoy := count("/v1/secrets/locked/plain"), count("/v1/secrets/locked/decoy")
	if shape(decoy) != shape(plain) || countHoneyActions(decoy) != 1 {
		t.Errorf("per-agent fingerprint: decoy wrote %v, a plain name writes %v", decoy, plain)
	}
}

func countHoneyActions(a []string) int {
	n := 0
	for _, x := range a {
		if x == "HONEYTOKEN_TRIGGERED" {
			n++
		}
	}
	return n
}

// RGT-548 review (Kilo): the frozen-vault tripwire must find the secret name
// wherever the caller put it in the JSON body: a large "value" (or "params")
// before the name must not hide it.
func TestFreezeHoneytokenNameAfterALargeValue(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	if err := f.stack.Vault.AddHoneytoken(t.Context(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	f.freeze()
	big := strings.Repeat("A", 200<<10)
	body := func(format string) json.RawMessage { return json.RawMessage(fmt.Sprintf(format, big)) }
	c, m, _ := f.do("POST", "/v1/secrets", f.alice,
		body(`{"value":"%s","purpose":"ci","namespace":"prod","name":"decoy"}`))
	wantFrozen(t, "set, name after a 200 KiB value", c, m)
	c, m, _ = f.do("POST", "/v1/secrets/prod/decoy/use", f.alice,
		body(`{"action":"echo","params":{"message":"%s"},"purpose":"late"}`))
	wantFrozen(t, "use, purpose after 200 KiB of params", c, m)
	rows := f.rows("HONEYTOKEN_TRIGGERED")
	if len(rows) != 2 || !strings.Contains(rows[0].details, `"purpose": "ci"`) || !strings.Contains(rows[1].details, `"purpose": "late"`) {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows: %+v", rows)
	}
}

// Legacy shared token while frozen: the agent in the row is the one the
// unfrozen handler would have used (the claimed one, else "cli" for set and
// lease), not an empty string.
func TestFreezeHoneytokenLegacyAgentDefaults(t *testing.T) {
	e := newEnv(t, envOpts{freezeFile: filepath.Join(privateDir(t), "freeze")})
	if err := e.stack.Vault.AddHoneytoken(t.Context(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.stack.Freeze.FreezeFile(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && !e.stack.Freeze.Frozen(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if !e.stack.Freeze.Frozen() {
		t.Fatal("the vault did not freeze")
	}
	e.agent("POST", "/v1/secrets", map[string]any{"name": "decoy", "value": "x", "namespace": "prod"})
	e.agent("POST", "/v1/secrets", map[string]any{"name": "decoy", "value": "x", "namespace": "prod", "agent": "mallory", "purpose": "p"})
	e.agent("POST", "/v1/secrets/prod/decoy/lease", map[string]any{"purpose": "p"})
	e.agent("POST", "/v1/secrets/prod/decoy/revoke", nil)
	var agents []string
	for _, r := range e.auditRows("") {
		if r["action"] == "HONEYTOKEN_TRIGGERED" {
			var d struct {
				Agent string `json:"agent"`
			}
			_ = json.Unmarshal([]byte(fmt.Sprint(r["details"])), &d)
			agents = append(agents, d.Agent)
		}
	}
	sort.Strings(agents)
	if fmt.Sprint(agents) != "[cli cli mallory system]" {
		t.Fatalf("agents recorded while frozen: %v, want set->cli, lease->cli, claimed mallory, revoke->system", agents)
	}
}

// When the operator's list cannot tell whether a queue entry names a decoy
// (the lookup failed), the entry says so ("decoy_unknown"); it is never listed
// as an ordinary name (PR #88 review).
func TestRequestsListSaysWhenTheDecoyLookupFailed(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true})
	tk, err := e.stack.Broker.Submit(approval.NewRequest("bot", "open", "some-name", "p", approval.WithAction("read")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.stack.Broker.Deny(tk.ID(), "test over", "operator"); tk.Wait(context.Background()) }()
	_, m, _ := e.call("GET", "/v1/requests", e.opTok, nil)
	entry := m["requests"].([]any)[0].(map[string]any)
	if entry["decoy"] != nil || entry["decoy_unknown"] != nil {
		t.Fatalf("an ordinary entry carries a decoy flag: %v", entry)
	}
	db := e.rawDB()
	if _, err := db.Exec(`ALTER TABLE honeytokens RENAME TO honeytokens_gone`); err != nil {
		t.Fatal(err)
	}
	_, m, _ = e.call("GET", "/v1/requests", e.opTok, nil)
	entry = m["requests"].([]any)[0].(map[string]any)
	if entry["decoy_unknown"] != true || entry["decoy"] != nil {
		t.Fatalf("a failed lookup was listed as an ordinary name: %v", entry)
	}
}

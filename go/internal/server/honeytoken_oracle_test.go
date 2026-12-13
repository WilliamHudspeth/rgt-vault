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
}

func honeyRoutes() []honeyRoute {
	return []honeyRoute{
		{"lease", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets/"+ns+"/"+name+"/lease", e.agentTok, map[string]any{"agent": "bot", "purpose": "p"})
		}, func(ns, name string) error { return vault.ReadDenied("bot", name, ns, "p") }},
		{"use", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets/"+ns+"/"+name+"/use", e.agentTok,
				map[string]any{"action": "echo", "agent": "bot", "purpose": "p"})
		}, func(ns, name string) error { return vault.ReadDenied("bot", name, ns, "p") }},
		{"set", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets", e.agentTok,
				map[string]any{"name": name, "value": "x", "namespace": ns, "agent": "bot", "purpose": "p"})
		}, func(ns, name string) error { return vault.WriteDenied("bot", name, ns, "p") }},
		{"revoke", func(e *testEnv, ns, name string) (int, map[string]any, *httptest.ResponseRecorder) {
			return e.call("POST", "/v1/secrets/"+ns+"/"+name+"/revoke?agent=bot", e.agentTok, nil)
		}, func(string, string) error { return vault.RevokeDenied() }},
	}
}

func stripID(m map[string]any) string {
	c := map[string]any{}
	for k, v := range m {
		if k != "incident_id" {
			c[k] = v
		}
	}
	return fmt.Sprint(c)
}

func headersOf(rec *httptest.ResponseRecorder) string {
	return fmt.Sprint(rec.Header())
}

func TestHoneytokenAnswersLikeADenialOnEveryRoute(t *testing.T) {
	for _, rt := range honeyRoutes() {
		t.Run(rt.name, func(t *testing.T) {
			e := newEnv(t, envOpts{policy: honeyPolicy})
			// The policy refusal of a name nobody registered, in a namespace
			// the agent may not touch: the reference answer.
			refCode, refBody, refRec := rt.call(e, "locked", "decoy")
			if refCode != http.StatusForbidden || refBody["error"] != "PolicyDeniedError" {
				t.Fatalf("reference refusal: %d %v", refCode, refBody)
			}
			ref := stripID(refBody)
			if hasAction(e.auditRows(""), "HONEYTOKEN_TRIGGERED") {
				t.Fatal("a plain denial tripped the wire")
			}

			// The same request after registering the decoy there: byte for
			// byte the same answer, and the wire trips.
			for _, ns := range []string{"locked", "open"} {
				if err := e.stack.Vault.AddHoneytoken(t.Context(), ns, "decoy"); err != nil {
					t.Fatal(err)
				}
			}
			code, body, rec := rt.call(e, "locked", "decoy")
			if code != refCode || stripID(body) != ref {
				t.Errorf("decoy in a denied namespace answers\n  %d %s\nbut a denial is\n  %d %s", code, stripID(body), refCode, ref)
			}
			if headersOf(rec) != headersOf(refRec) {
				t.Errorf("headers differ: %s vs %s", headersOf(rec), headersOf(refRec))
			}
			if n := countRows(e.auditRows(""), "HONEYTOKEN_TRIGGERED"); n != 1 {
				t.Errorf("HONEYTOKEN_TRIGGERED rows after the first hit: %d", n)
			}

			// In a namespace the agent may use, the decoy is still refused
			// like the vault's own denial for this very operation: same
			// status, class, headers, and the text the vault itself builds.
			code, body, rec = rt.call(e, "open", "decoy")
			want := rt.denied("open", "decoy").Error()
			if code != http.StatusForbidden || body["error"] != "PolicyDeniedError" || body["detail"] != want {
				t.Errorf("decoy in an allowed namespace: %d %v, want 403 PolicyDeniedError %q", code, body, want)
			}
			if headersOf(rec) != headersOf(refRec) {
				t.Errorf("headers differ: %s vs %s", headersOf(rec), headersOf(refRec))
			}
			if n := countRows(e.auditRows(""), "HONEYTOKEN_TRIGGERED"); n != 2 {
				t.Errorf("HONEYTOKEN_TRIGGERED rows after the second hit: %d, want 2", n)
			}
			for _, s := range []string{rec.Body.String(), stripID(body)} {
				if strings.Contains(strings.ToLower(s), "honeytoken") {
					t.Errorf("response names the honeytoken: %s", s)
				}
			}
		})
	}
}

// The fingerprint route's one answer for a secret the caller may not see is a
// 404; a decoy gets exactly it (it used to be a 403 naming the honeytoken).
func TestHoneytokenFingerprintLooksLikeMissing(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy})
	mc, mb, mrec := e.call("GET", "/v1/secrets/open/nothing", e.agentTok, nil)
	if err := e.stack.Vault.AddHoneytoken(t.Context(), "open", "decoy"); err != nil {
		t.Fatal(err)
	}
	c, b, rec := e.call("GET", "/v1/secrets/open/decoy", e.agentTok, nil)
	if c != mc || stripID(b) != stripID(mb) || headersOf(rec) != headersOf(mrec) {
		t.Fatalf("decoy %d %v / missing %d %v", c, b, mc, mb)
	}
	if !hasAction(e.auditRows(""), "HONEYTOKEN_TRIGGERED") {
		t.Fatal("the alarm was not raised")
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

// With approval required for set and revoke, a decoy is never parked in the
// operator's queue (it is handled like a denial): it trips at once and is
// refused at once.
func TestHoneytokenIsNotParkedForApproval(t *testing.T) {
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
	// A real name is parked and, unanswered, denied by the timeout: the
	// control that shows the gate is on.
	if _, b, _ := honeyRoutes()[2].call(e, "open", "real"); !strings.Contains(fmt.Sprint(b["detail"]), "approval timed out") {
		t.Fatalf("control: a real name was not parked for approval: %v", b)
	}
	if err := e.stack.Vault.AddHoneytoken(t.Context(), "open", "decoy"); err != nil {
		t.Fatal(err)
	}
	for _, rt := range honeyRoutes() {
		if rt.name != "set" && rt.name != "revoke" {
			continue
		}
		code, body, _ := rt.call(e, "open", "decoy")
		if code != http.StatusForbidden || body["error"] != "PolicyDeniedError" || strings.Contains(fmt.Sprint(body["detail"]), "approval") {
			t.Errorf("%s: %d %v", rt.name, code, body)
		}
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

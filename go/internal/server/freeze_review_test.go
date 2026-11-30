package server

// RGT-540 security review (PR #76): adversarial tests adopted from the
// reviewer, plus the poller re-deny, accurate reasons (L-1), the freeze
// directory check (L-2) and honeytokens during a freeze (M-3).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// flipHook reports unfrozen for its first flipAt-1 Frozen calls, then
// frozen: it starts a freeze at an exact point inside a request.
type flipHook struct {
	*hooks.Base
	calls  atomic.Int32
	flipAt int32
}

func (h *flipHook) Frozen() bool { return h.calls.Add(1) >= h.flipAt }
func (h *flipHook) Consult(context.Context, vault.HookRequest) (vault.HookResponse, error) {
	return vault.HookResponse{Decision: vault.HookAllow, Reason: "x"}, nil
}

// withFlip rebuilds f's handler with a kill switch driven by a flipHook
// (the vault keeps its own, unfrozen hook).
func (f *freezeEnv) withFlip(flipAt int32) *flipHook {
	f.t.Helper()
	fh := &flipHook{Base: hooks.NewBase("flip"), flipAt: flipAt}
	fc := newFreezeController(fh, f.stack.Vault, f.stack.Broker, nil, 0)
	h, err := New(Config{Vault: f.stack.Vault, Tokens: f.store, Broker: f.stack.Broker, GatedOps: f.stack.GatedOps,
		Actions: f.stack.Actions, Capabilities: f.stack.Capabilities, Freeze: fc})
	if err != nil {
		f.t.Fatal(err)
	}
	f.h = h
	return fh
}

func flat(m map[string]any) string { return fmt.Sprint(m) }

// Walk the real chi route table: while frozen every route answers 503 to
// every token that passes the scope check, except the allow-list; nothing
// leaks a value; an unauthenticated caller never sees 503.
func TestReview540_RouteWalk(t *testing.T) {
	f := newFreezeEnv(t, true, nil, nil)
	f.seed("prod", "api", "SENTINEL-VALUE-540", false)
	mint := func(agent string, s ...auth.Scope) string {
		tok, _, err := f.store.Mint(auth.MintOptions{Agent: agent, Scopes: s})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	toks := map[string]string{
		"agent": f.alice, "lease": mint("alice", auth.ScopeAgent, auth.ScopeLease), "audit": mint("aud", auth.ScopeAudit),
		"operator": f.opA, "all": mint("alice", auth.AllScopes...),
	}
	routes, ok := f.h.(chi.Routes)
	if !ok {
		t.Fatalf("handler %T is not chi.Routes", f.h)
	}
	type rt struct{ method, path string }
	var all []rt
	if err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		p := strings.NewReplacer("{namespace}", "prod", "{name}", "api", "{id}", "x").Replace(route)
		all = append(all, rt{method, p})
		if strings.HasSuffix(p, "/") && len(p) > 1 {
			all = append(all, rt{method, strings.TrimSuffix(p, "/")})
		} else {
			all = append(all, rt{method, p + "/"})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(all) < 30 {
		t.Fatalf("only %d routes walked", len(all))
	}
	f.freeze()
	allowed := map[string]bool{
		"GET /healthz": true, "GET /crossdomain.xml": true, "GET /clientaccesspolicy.xml": true,
		"GET /v1/audit": true, "POST /v1/audit/verify": true, "GET /v1/requests": true, "POST /v1/requests/x/deny": true,
	}
	body := map[string]any{"name": "n", "namespace": "prod", "value": "v", "action": "echo", "purpose": "p",
		"target": "dek", "capability": "secrets.echo", "agent": "alice"}
	for _, r := range all {
		key := r.method + " " + r.path
		for tn, tok := range toks {
			c, m, _ := f.do(r.method, r.path, tok, body)
			if strings.Contains(flat(m), "SENTINEL") {
				t.Errorf("LEAK %s token=%s: %d %v", key, tn, c, m)
			}
			switch {
			case allowed[key]:
				if c == 503 {
					t.Errorf("%s token=%s: allowed route refused 503", key, tn)
				}
			case c == 503, c == 403, c == 404, c == 405, c == 400:
				// 503 = the freeze; the others are scope/routing refusals before it
			default:
				t.Errorf("%s token=%s: %d %v while frozen", key, tn, c, m)
			}
		}
		if c, m, _ := f.do(r.method, r.path, "", body); c == 503 {
			t.Errorf("%s unauthenticated: 503 reveals the freeze %v", key, m)
		}
	}
	for _, meth := range []string{"HEAD", "OPTIONS", "PUT", "DELETE", "PATCH"} {
		for _, p := range []string{"/v1/secrets", "/v1/secrets/prod/api/lease", "/v1/audit", "/v1/requests/x/deny"} {
			if c, m, _ := f.do(meth, p, toks["all"], body); c == 200 {
				t.Errorf("%s %s while frozen: 200 %v", meth, p, m)
			}
		}
	}
}

// The handler re-checks inside the lease callback: a freeze that begins
// after the gate and after the vault's own hook check still keeps the value
// in the process (lease) and away from the action (use).
func TestReview540_LeaseCallbackRecheck(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	f.seed("prod", "api", "SENTINEL-VALUE-540", false)
	leaseTok, _, err := f.store.Mint(auth.MintOptions{Agent: "alice", Scopes: []auth.Scope{auth.ScopeAgent, auth.ScopeLease}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, tok string
		body      map[string]any
	}{
		{"/v1/secrets/prod/api/lease", leaseTok, map[string]any{"purpose": "p"}},
		{"/v1/secrets/prod/api/use", f.alice, map[string]any{"action": "echo", "purpose": "p"}},
	} {
		fh := f.withFlip(2) // call 1 = FreezeGate, call 2 = the callback re-check
		c, m, _ := f.do("POST", tc.path, tc.tok, tc.body)
		if c != 503 || strings.Contains(flat(m), "SENTINEL") {
			t.Errorf("%s: freeze during the lease: %d %v", tc.path, c, m)
		}
		if n := fh.calls.Load(); n < 2 {
			t.Errorf("%s: the callback did not re-check (%d calls)", tc.path, n)
		}
	}
}

// A gated operation: the check before it is queued (flip at call 2) and
// the check after the approval returns (flip at call 3). DEK rotate and the
// fingerprint do not consult the vault hook, so for them these checks are
// the only guard.
func TestReview540_GatedPreSubmitAndPostWait(t *testing.T) {
	for _, flipAt := range []int32{2, 3} {
		f := newFreezeEnv(t, false, []approval.GatedOp{approval.OpSet}, nil)
		f.withFlip(flipAt)
		ch := f.async("POST", "/v1/secrets", f.alice, map[string]any{"name": "n", "namespace": "prod", "value": "v"})
		var got asyncResp
		parked := false
	wait:
		for i := 0; i < 500; i++ {
			if l := f.stack.Broker.List(); len(l) == 1 {
				parked = true
				if err := f.stack.Broker.ApproveBy(l[0].RequestID, "",
					approval.Approver{Name: "ops2", Identity: approval.Identity{TokenID: "tok_other", Agent: "ops2"}}); err != nil {
					t.Fatalf("approve: %v", err)
				}
				break
			}
			select {
			case got = <-ch:
				break wait
			default:
				time.Sleep(5 * time.Millisecond)
			}
		}
		if got.code == 0 {
			got = <-ch
		}
		if flipAt == 2 && parked {
			t.Errorf("pre-submit: the request was queued while frozen")
		}
		if flipAt == 3 && !parked {
			t.Errorf("post-wait: the request never reached the queue")
		}
		if got.code != 503 {
			t.Errorf("flipAt=%d: %d %v", flipAt, got.code, got.body)
		}
		secrets, err := f.stack.Vault.Store().IterAllActiveSecrets(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range secrets {
			if s.Name == "n" {
				t.Errorf("flipAt=%d: the gated set wrote the secret while frozen", flipAt)
			}
		}
	}
}

// While frozen the poller keeps denying anything that reaches the queue
// after the freeze-time sweep (a request already past the HTTP gate).
func TestFreezePollerReDeniesQueuedRequests(t *testing.T) {
	f := newFreezeEnv(t, true, nil, nil)
	f.freeze()
	f.waitRows(EventVaultFrozen, 1) // the freeze-time sweep is done
	ticket, err := f.stack.Broker.Submit(approval.NewRequest("alice", "prod", "api", "p"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := ticket.Wait(ctx)
	if d.Allowed || d.Reason != FrozenReason || d.DecidedBy != "system" {
		t.Fatalf("a request queued while frozen: %+v", d)
	}
}

// L-1: the recorded reason names what changed the state. A SIGUSR2 that
// arrives after the file appeared but before the poll saw it must not
// become the reason of the freeze.
func TestFreezeReasonsAreAccurate(t *testing.T) {
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) { o.FreezePoll = time.Hour })
	fc := f.stack.Freeze
	f.freeze()
	fc.Unfreeze("USR2 signal") // before any poll
	rows := f.waitRows(EventVaultFrozen, 1)
	if !strings.Contains(rows[0].details, "freeze file created") || strings.Contains(rows[0].details, "USR2") {
		t.Fatalf("VAULT_FROZEN reason: %+v", rows[0])
	}
	refused := f.waitRows(EventUnfreezeRefused, 1)
	if !strings.Contains(refused[0].details, "cleared the signal freeze") || !strings.Contains(refused[0].details, "still asserts the freeze") {
		t.Fatalf("refusal: %+v", refused[0])
	}
	// Signal + file: SIGUSR2 clears the signal part (and says so); removing
	// the file then unfreezes completely, and the reason is the file.
	fc.Freeze("USR1 signal")
	fc.Unfreeze("USR2 signal")
	if n := len(f.waitRows(EventUnfreezeRefused, 2)); n != 2 {
		t.Fatalf("refusals: %d", n)
	}
	f.thaw()
	fc.check(context.Background(), "", false) // the poll, without waiting an hour
	if fc.Frozen() {
		t.Fatal("still frozen after the file was removed")
	}
	un := f.waitRows(EventVaultUnfrozen, 1)
	if !strings.Contains(un[0].details, "freeze file removed") {
		t.Fatalf("VAULT_UNFROZEN reason: %+v", un[0])
	}
}

// openFreezeStack opens a throw-away stack with the given freeze file.
func openFreezeStack(t *testing.T, file string, allow bool) (*Stack, error) {
	t.Helper()
	s, err := OpenStack(context.Background(), StackOptions{
		DBPath: filepath.Join(t.TempDir(), "v.db"), MasterProvider: providerstest.NewMemory(), KDFParams: testKDF,
		FreezeFile: file, AllowWritableFreezeDir: allow,
	})
	if s != nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

// L-2 (every platform): the freeze file's directory must exist, and a
// private directory is accepted. The permission part is Unix-only
// (freeze_unix_test.go): on Windows the directory check refuses only
// reparse points.
func TestFreezeDirChecks(t *testing.T) {
	if _, err := openFreezeStack(t, filepath.Join(privateDir(t), "no", "such", "freeze"), false); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing directory: %v", err)
	}
	dir := privateDir(t)
	s, err := openFreezeStack(t, filepath.Join(dir, "freeze"), false)
	if err != nil {
		t.Fatalf("private directory refused: %v", err)
	}
	want, _ := filepath.EvalSymlinks(dir)
	if got := s.Freeze.FreezeFile(); got != filepath.Join(want, "freeze") {
		t.Fatalf("watched path %q, want the resolved %q", got, filepath.Join(want, "freeze"))
	}
}

// M-3: a honeytoken accessed while frozen still trips: the same
// HONEYTOKEN_TRIGGERED row as when not frozen, plus a security event, and
// the caller gets the same 503 as any frozen request.
func TestFreezeHoneytokenStillTrips(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	f.seed("prod", "real", "v", false)
	if err := f.stack.Vault.AddHoneytoken(context.Background(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	leaseTok, _, err := f.store.Mint(auth.MintOptions{Agent: "alice", Scopes: []auth.Scope{auth.ScopeAgent, auth.ScopeLease}})
	if err != nil {
		t.Fatal(err)
	}
	f.freeze()
	strip := func(m map[string]any) map[string]any {
		delete(m, "incident_id")
		return m
	}
	_, decoy, _ := f.do("POST", "/v1/secrets/prod/decoy/lease", leaseTok, map[string]any{"purpose": "exfil"})
	_, real, _ := f.do("POST", "/v1/secrets/prod/real/lease", leaseTok, map[string]any{"purpose": "exfil"})
	if flat(strip(decoy)) != flat(strip(real)) {
		t.Fatalf("decoy answer differs from a real one while frozen:\n%v\n%v", decoy, real)
	}
	c, m, _ := f.do("POST", "/v1/secrets/prod/decoy/use", f.alice, map[string]any{"action": "echo", "purpose": "p2"})
	wantFrozen(t, "use of a decoy", c, m)
	c, m, _ = f.do("GET", "/v1/secrets/prod/decoy", f.alice, nil)
	wantFrozen(t, "fingerprint of a decoy", c, m)

	rows := f.rows("HONEYTOKEN_TRIGGERED")
	if len(rows) != 3 {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows while frozen: %+v", rows)
	}
	want := []string{`"agent": "alice", "namespace": "prod", "purpose": "exfil"`, `"purpose": "p2"`, `"agent": "system", "namespace": "prod", "purpose": "fingerprint"`}
	for i, r := range rows {
		if r.secret != "decoy" || !strings.Contains(r.details, `"severity": "critical"`) || !strings.Contains(r.details, want[i]) {
			t.Errorf("row %d: %+v", i, r)
		}
	}
	// The handler's notifier (Config.Notifier) receives the event, once per
	// token per coalescing window (two tokens here).
	if n := f.h2Env.notes.count("HONEYTOKEN_TRIGGERED"); n != 2 {
		t.Fatalf("security events: %v", f.h2Env.notes.kinds())
	}
	// A real secret while frozen triggers nothing.
	if len(f.rows("HONEYTOKEN_TRIGGERED")) != 3 {
		t.Fatal("a real secret was recorded as a honeytoken")
	}
}

// LOW-5: a decoy flood while frozen is bounded: at most 100 rows per agent
// per window (a limiter of its own), and one security event per token per
// window carries the suppressed count.
func TestFreezeHoneytokenFloodIsBounded(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	if err := f.stack.Vault.AddHoneytoken(context.Background(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	f.freeze()
	for i := 0; i < 130; i++ {
		c, m, _ := f.do("GET", "/v1/secrets/prod/decoy", f.alice, nil)
		wantFrozen(t, "decoy flood", c, m)
	}
	if n := len(f.rows("HONEYTOKEN_TRIGGERED")); n != vault.DefaultRateLimit {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows for 130 hits: %d, want %d", n, vault.DefaultRateLimit)
	}
	if n := f.h2Env.notes.count("HONEYTOKEN_TRIGGERED"); n != 1 {
		t.Fatalf("security events for a flood: %d", n)
	}
}

// Round-3 LOW-3: ordinary requests while frozen are charged to no limiter:
// they cannot hide a later decoy hit, and the agent is not rate limited
// once the freeze ends.
func TestFreezeOrdinaryRequestsDoNotUseTheLeaseBudget(t *testing.T) {
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) { o.RateLimit, o.RateWindow = 5, time.Hour })
	f.seed("prod", "real", "v", false)
	if err := f.stack.Vault.AddHoneytoken(context.Background(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	f.freeze()
	for i := 0; i < 20; i++ {
		c, m, _ := f.do("POST", "/v1/secrets/prod/real/use", f.alice, map[string]any{"action": "echo", "purpose": "p"})
		wantFrozen(t, "ordinary use", c, m)
	}
	c, m, _ := f.do("GET", "/v1/secrets/prod/decoy", f.alice, nil)
	wantFrozen(t, "decoy after many frozen requests", c, m)
	if n := len(f.rows("HONEYTOKEN_TRIGGERED")); n != 1 {
		t.Fatalf("the decoy hit after 20 frozen requests left %d rows", n)
	}
	f.thaw()
	if c, m, _ := f.do("POST", "/v1/secrets/prod/real/use", f.alice, map[string]any{"action": "echo", "purpose": "p"}); c != 200 {
		t.Fatalf("use right after the freeze: %d %v (the freeze used up the lease budget?)", c, m)
	}
}

// LOW-7: every branch of the recorded reason, driven step by step (no
// poller: the poll interval is an hour and check runs by hand).
func TestFreezeReasonBranches(t *testing.T) {
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) { o.FreezePoll = time.Hour })
	fc := f.stack.Freeze
	poll := func() { fc.check(context.Background(), "", false) }
	last := func(action string) string {
		rows := f.rows(action)
		if len(rows) == 0 {
			t.Fatalf("no %s row", action)
		}
		return rows[len(rows)-1].details
	}
	steps := []struct {
		do     func()
		action string
		want   string
	}{
		{func() { f.freeze(); poll() }, EventVaultFrozen, "Reason: freeze file created"},             // poll sees the file
		{func() { f.thaw(); poll() }, EventVaultUnfrozen, "Reason: freeze file removed"},             // poll sees it gone
		{func() { fc.Freeze("USR1 signal") }, EventVaultFrozen, "Reason: USR1 signal"},               // signal freeze
		{func() { fc.Unfreeze("USR2 signal") }, EventVaultUnfrozen, "Reason: USR2 signal"},           // signal unfreeze
		{func() { f.freeze(); fc.Unfreeze("USR2 signal") }, EventVaultFrozen, "freeze file created"}, // contrary trigger
	}
	for i, s := range steps {
		before := len(f.rows(s.action))
		s.do()
		if n := len(f.rows(s.action)); n != before+1 {
			t.Fatalf("step %d: %d new %s rows", i, n-before, s.action)
		}
		if got := last(s.action); !strings.Contains(got, s.want) {
			t.Fatalf("step %d: %s reason %q, want %q", i, s.action, got, s.want)
		}
	}
}

// Kilo (1): Close before start returns instead of waiting for a poller
// that never ran; Close twice is fine.
func TestFreezeControllerCloseBeforeStart(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	fc := newFreezeController(hooks.NewOffHook(), f.stack.Vault, nil, nil, 0)
	done := make(chan struct{})
	go func() {
		fc.Close()
		fc.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close before start hung")
	}
	fc.start(context.Background()) // after Close: starts no poller
	fc.Close()
	f.stack.Freeze.Close() // the stack's own controller: started, then closed twice
	f.stack.Freeze.Close()
}

// Kilo (3): error precedence while frozen (see handlers/freeze.go).
func TestFreezeErrorPrecedence(t *testing.T) {
	f := newFreezeEnv(t, true, nil, nil)
	bad := "not json"
	// Not frozen: a malformed body is a client error.
	if c, _, _ := f.do("POST", "/v1/secrets", f.alice, bad); c == 503 || c < 400 || c >= 500 {
		t.Fatalf("malformed body, not frozen: %d", c)
	}
	f.freeze()
	// 1. Authentication first: the freeze is not revealed.
	if c, _, _ := f.do("POST", "/v1/secrets", "wrong-token", bad); c != http.StatusUnauthorized {
		t.Fatalf("bad token while frozen: %d", c)
	}
	// 1b. The route-scope check is in the auth middleware too: a token
	// without the route's scope gets 403, frozen or not.
	if c, _, _ := f.do("POST", "/v1/rotate", f.alice, map[string]any{"target": "dek"}); c != http.StatusForbidden {
		t.Fatalf("agent token on an operator route while frozen: %d", c)
	}
	// 2. The gate comes before the handler's own checks: a malformed body
	// gets the freeze, not a 4xx.
	c, m, _ := f.do("POST", "/v1/secrets", f.alice, bad)
	wantFrozen(t, "malformed body", c, m)
	// 3. Allowed routes keep their own errors.
	if c, m, _ := f.do("POST", "/v1/requests/no-such-id/deny", f.opA, map[string]any{}); c == 503 || c == 200 {
		t.Fatalf("deny of an unknown request while frozen: %d %v", c, m)
	}
	if c, _, _ := f.do("GET", "/v1/audit?limit=0", f.opA, nil); c != http.StatusBadRequest {
		t.Fatalf("bad audit limit while frozen: %d", c)
	}
	if c, _, _ := f.do("GET", "/v1/audit", f.alice, nil); c != http.StatusForbidden {
		t.Fatalf("audit with an agent token while frozen: %d", c)
	}
}

// Kilo (4): the operations --require-approval-for gates (set, rotate,
// revoke) are also refused by the vault's own hook while frozen, so an
// approval that lands as the freeze begins cannot run them even past the
// handler's post-approval check. The fingerprint is not hooked: it is
// refused by the gate only (it reveals no value).
func TestFreezeVaultHookRefusesGatedOperations(t *testing.T) {
	f := newFreezeEnv(t, false, []approval.GatedOp{approval.OpSet, approval.OpRotate, approval.OpRevoke}, nil)
	f.seed("prod", "api", "v", false)
	f.freeze()
	ctx := context.Background()
	for name, err := range map[string]error{
		"set": f.stack.Vault.SetSecret(ctx, vault.SetSecretRequest{Name: "n", Namespace: "prod", Agent: "alice",
			Purpose: "p", Value: []byte("v")}),
		"revoke":        f.stack.Vault.RevokeSecret(ctx, "prod", "api", "alice"),
		"rotate dek":    f.stack.Vault.RotateDEK(ctx),
		"rotate master": f.stack.Vault.RotateMaster(ctx),
	} {
		if !errors.Is(err, vault.ErrPolicyDenied) {
			t.Errorf("%s while frozen: %v", name, err)
		}
	}
}

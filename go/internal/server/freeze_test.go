package server

// RGT-540: the kill switch (freeze file + in-memory freeze) through the real
// HTTP stack. Every test here fails when the check it names is removed.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

const frozenBody = "the vault is frozen by the operator"

type freezeEnv struct {
	*h2Env
	file  string
	notes *recNotifier
}

// newFreezeEnv is the H2 environment with a freeze file and a fast poll.
// approvalOn keeps --require-approval; gated adds --require-approval-for.
func newFreezeEnv(t *testing.T, approvalOn bool, gated []approval.GatedOp, mod func(*StackOptions)) *freezeEnv {
	t.Helper()
	file := filepath.Join(privateDir(t), "freeze")
	notes := &recNotifier{}
	e := newH2Env(t, func(o *StackOptions) {
		o.FreezeFile = file
		o.FreezePoll = 10 * time.Millisecond
		o.Notifier = notes
		o.RequireApproval = approvalOn
		o.RequireApprovalFor = gated
		if !approvalOn && len(gated) == 0 {
			o.TOTPSecretFile = ""
		}
		if mod != nil {
			mod(o)
		}
	})
	h, err := New(Config{
		Vault: e.stack.Vault, Tokens: e.store, Broker: e.stack.Broker, GatedOps: e.stack.GatedOps,
		Notifier: e.notes, Actions: e.stack.Actions, Capabilities: e.stack.Capabilities,
		Freeze: e.stack.Freeze,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	return &freezeEnv{h2Env: e, file: file, notes: notes}
}

func (f *freezeEnv) freeze() {
	f.t.Helper()
	if err := os.WriteFile(f.file, nil, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *freezeEnv) thaw() {
	f.t.Helper()
	if err := os.Remove(f.file); err != nil {
		f.t.Fatal(err)
	}
}

// waitRows waits until the audit log holds n rows of action.
func (f *freezeEnv) waitRows(action string, n int) []rowView {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows := f.rows(action)
		if len(rows) >= n {
			return rows
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("want %d %s row(s), have %d: %+v", n, action, len(rows), f.audit())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func wantFrozen(t *testing.T, what string, code int, m map[string]any) {
	t.Helper()
	if code != http.StatusServiceUnavailable || m["error"] != "VaultFrozen" || m["detail"] != frozenBody {
		t.Fatalf("%s while frozen: %d %v, want 503 VaultFrozen", what, code, m)
	}
}

func TestFreezeFileRefusesEveryPathAndRestores(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	f.seed("prod", "api", "SENTINEL-VALUE", false)
	op := f.opA
	ttl := 120
	cap := func() (int, map[string]any) {
		ttl++ // a distinct token per call (single-use tokens)
		tok, err := f.signer.Sign("alice", "secrets.echo", 1, nil, ttl)
		if err != nil {
			t.Fatal(err)
		}
		c, m, _ := f.do("POST", "/v1/capabilities/execute", f.alice,
			map[string]any{"capability": "secrets.echo", "capability_token": tok, "payload": map[string]any{"message": "hi"}})
		return c, m
	}
	use := func() (int, map[string]any) {
		c, m, _ := f.do("POST", "/v1/secrets/prod/api/use", f.alice, map[string]any{"action": "echo", "purpose": "p"})
		return c, m
	}
	if c, m := use(); c != 200 {
		t.Fatalf("use before the freeze: %d %v", c, m)
	}
	if c, m := cap(); c != 200 {
		t.Fatalf("capability before the freeze: %d %v", c, m)
	}

	f.freeze()
	// No waiting for the poller: every request checks the file itself.
	c, m := use()
	wantFrozen(t, "REST use", c, m)
	c, m = cap()
	wantFrozen(t, "capability execute", c, m)
	leaseTok, _, err := f.store.Mint(auth.MintOptions{Agent: "alice", Scopes: []auth.Scope{auth.ScopeAgent, auth.ScopeLease}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		method, path, token string
		body                any
	}{
		{"POST", "/v1/secrets/prod/api/lease", leaseTok, map[string]any{}},
		{"POST", "/v1/secrets", f.alice, map[string]any{"name": "n", "namespace": "prod", "value": "v"}},
		{"GET", "/v1/secrets?namespace=prod", f.alice, nil},
		{"GET", "/v1/secrets/prod/api", f.alice, nil},
		{"POST", "/v1/secrets/prod/api/revoke", f.alice, nil},
		{"POST", "/v1/policy/simulate", f.alice, map[string]any{"agent": "alice", "namespace": "prod", "purpose": "p", "action": "read"}},
		{"GET", "/v1/capabilities", f.alice, nil},
		{"GET", "/v1/capabilities/list", f.alice, nil},
		{"GET", "/v1/actions", f.alice, nil},
		{"POST", "/v1/rotate", op, map[string]any{"target": "dek"}},
		{"POST", "/v1/requests/x/approve", op, map[string]any{}},
	} {
		c, m, _ := f.do(r.method, r.path, r.token, r.body)
		wantFrozen(t, r.method+" "+r.path, c, m)
	}
	// The operator can still investigate.
	if c, m, _ := f.do("GET", "/v1/audit?limit=5", op, nil); c != 200 {
		t.Fatalf("audit while frozen: %d %v", c, m)
	}
	if c, m, _ := f.do("POST", "/v1/audit/verify", op, nil); c != 200 {
		t.Fatalf("audit verify while frozen: %d %v", c, m)
	}
	if c, m, _ := f.do("GET", "/healthz", op, nil); c != 200 || m["frozen"] != true || m["freeze_file"] != f.file {
		t.Fatalf("healthz while frozen: %d %v", c, m)
	}
	// The public /healthz does not reveal the freeze.
	if c, m, _ := f.do("GET", "/healthz", "", nil); c != 200 || len(m) != 1 {
		t.Fatalf("public healthz: %d %v", c, m)
	}
	// An unauthenticated caller gets 401, not the freeze.
	if c, _, _ := f.do("POST", "/v1/secrets/prod/api/use", "not-a-token", map[string]any{"action": "echo"}); c != http.StatusUnauthorized {
		t.Fatalf("bad token while frozen: %d", c)
	}
	// Defence in depth: the vault itself refuses while frozen.
	err = f.stack.Vault.Lease(context.Background(), vault.LeaseRequest{Name: "api", Namespace: "prod", Agent: "alice", Purpose: "p"},
		func([]byte) error { t.Fatal("the vault leased a secret while frozen"); return nil })
	if !errors.Is(err, vault.ErrPolicyDenied) {
		t.Fatalf("vault lease while frozen: %v", err)
	}

	rows := f.waitRows(EventVaultFrozen, 1)
	if !strings.Contains(rows[0].details, "freeze file created") {
		t.Fatalf("VAULT_FROZEN row: %+v", rows[0])
	}
	if f.notes.count(EventVaultFrozen) != 1 {
		t.Fatalf("security events: %v", f.notes.kinds())
	}

	f.thaw()
	if c, m := use(); c != 200 {
		t.Fatalf("use after the freeze file is removed: %d %v", c, m)
	}
	if c, m := cap(); c != 200 {
		t.Fatalf("capability after the freeze: %d %v", c, m)
	}
	rows = f.waitRows(EventVaultUnfrozen, 1)
	if !strings.Contains(rows[0].details, "freeze file removed") || f.notes.count(EventVaultUnfrozen) != 1 {
		t.Fatalf("VAULT_UNFROZEN row %+v, events %v", rows[0], f.notes.kinds())
	}
	if c, m, _ := f.do("GET", "/healthz", op, nil); m["frozen"] != false {
		t.Fatalf("healthz after the freeze: %d %v", c, m)
	}
	// The audit chain still verifies with the new rows in it.
	if ok, err := f.stack.Vault.VerifyAuditChain(context.Background()); err != nil || !ok {
		t.Fatalf("audit chain: %v %v", ok, err)
	}
}

func TestFreezeDeniesPendingApprovalRead(t *testing.T) {
	f := newFreezeEnv(t, true, nil, nil)
	f.seed("prod", "api", "SENTINEL-VALUE", false)
	ch := f.useAsync("prod", "api")
	f.pending(1)
	f.freeze()
	select {
	case r := <-ch:
		wantFrozen(t, "pending use", r.code, r.body)
	case <-time.After(10 * time.Second):
		t.Fatal("the pending request was not denied at freeze time")
	}
	rows := f.waitRows(EventVaultFrozen, 1)
	if !strings.Contains(rows[0].details, "pending approvals denied: 1") {
		t.Fatalf("VAULT_FROZEN row: %+v", rows[0])
	}
	denied := f.rows("APPROVAL_DENIED")
	if len(denied) != 1 || !strings.Contains(denied[0].details, frozenBody) {
		t.Fatalf("APPROVAL_DENIED rows: %+v", denied)
	}
	if len(f.rows("LEASE_GRANTED")) != 0 {
		t.Fatal("a lease was granted")
	}
	// Nothing new reaches the operator while frozen.
	if c, m, _ := f.do("POST", "/v1/secrets/prod/api/use", f.alice, map[string]any{"action": "echo", "purpose": "p"}); c != 503 {
		t.Fatalf("use while frozen: %d %v", c, m)
	}
	if got := f.stack.Broker.List(); len(got) != 0 {
		t.Fatalf("pending while frozen: %v", got)
	}
}

func TestFreezeDeniesPendingGatedOperation(t *testing.T) {
	f := newFreezeEnv(t, false, []approval.GatedOp{approval.OpSet}, nil)
	ch := f.async("POST", "/v1/secrets", f.alice, map[string]any{"name": "n", "namespace": "prod", "value": "v"})
	f.pending(1)
	f.freeze()
	select {
	case r := <-ch:
		wantFrozen(t, "pending gated set", r.code, r.body)
	case <-time.After(10 * time.Second):
		t.Fatal("the pending gated set was not denied at freeze time")
	}
	if len(f.rows("SECRET_SET")) != 0 {
		t.Fatalf("the secret was written: %+v", f.audit())
	}
}

// The approval gate wrapper: a request is not parked while frozen, and an
// approval that lands as the vault freezes is overridden.
func TestFrozenGate(t *testing.T) {
	frozen := false
	inner := approval.Gate(gateFunc(func(context.Context, approval.Request) approval.Decision {
		frozen = true // the freeze begins while the request waits
		return approval.Decision{Allowed: true, DecidedBy: "op"}
	}))
	g := frozenGate{inner: inner, frozen: func() bool { return frozen }}
	if d := g.Consult(context.Background(), approval.Request{}); d.Allowed || d.Reason != FrozenReason {
		t.Fatalf("approval racing the freeze: %+v", d)
	}
	called := false
	g.inner = gateFunc(func(context.Context, approval.Request) approval.Decision {
		called = true
		return approval.Decision{Allowed: true}
	})
	if d := g.Consult(context.Background(), approval.Request{}); d.Allowed || called {
		t.Fatalf("frozen: %+v, inner called %v", d, called)
	}
	frozen = false
	if d := g.Consult(context.Background(), approval.Request{}); !d.Allowed {
		t.Fatalf("not frozen: %+v", d)
	}
}

type gateFunc func(context.Context, approval.Request) approval.Decision

func (f gateFunc) Consult(ctx context.Context, r approval.Request) approval.Decision {
	return f(ctx, r)
}

// Precedence: the vault is frozen while the file exists OR the in-memory
// (signal) freeze is set. SIGUSR2 never lifts a freeze the file asserts.
func TestFreezePrecedenceFileAndSignal(t *testing.T) {
	f := newFreezeEnv(t, false, nil, nil)
	fc := f.stack.Freeze
	use := func() int {
		c, _, _ := f.do("POST", "/v1/secrets/prod/api/use", f.alice, map[string]any{"action": "echo", "purpose": "p"})
		return c
	}
	f.seed("prod", "api", "v", false)

	f.freeze()
	fc.Unfreeze("USR2 signal")
	if !fc.Frozen() || use() != 503 {
		t.Fatal("SIGUSR2 lifted a freeze the file asserts")
	}
	refused := f.waitRows(EventUnfreezeRefused, 1)
	if !strings.Contains(refused[0].details, "still asserts the freeze") || f.notes.count(EventUnfreezeRefused) != 1 {
		t.Fatalf("refusal row %+v events %v", refused[0], f.notes.kinds())
	}

	// Signal freeze on top, then the file goes: still frozen (the signal).
	fc.Freeze("USR1 signal")
	f.thaw()
	time.Sleep(50 * time.Millisecond) // several polls
	if !fc.Frozen() || use() != 503 {
		t.Fatal("removing the file lifted a signal freeze")
	}
	if n := len(f.rows(EventVaultUnfrozen)); n != 0 {
		t.Fatalf("VAULT_UNFROZEN written while still frozen (%d)", n)
	}
	fc.Unfreeze("USR2 signal")
	if fc.Frozen() {
		t.Fatal("SIGUSR2 did not lift the signal freeze")
	}
	if c, m, _ := f.do("POST", "/v1/secrets/prod/api/use", f.alice, map[string]any{"action": "echo", "purpose": "p"}); c != 200 {
		t.Fatalf("use after SIGUSR2: %d %v", c, m)
	}
	rows := f.waitRows(EventVaultUnfrozen, 1)
	if !strings.Contains(rows[0].details, "USR2 signal") {
		t.Fatalf("VAULT_UNFROZEN row: %+v", rows[0])
	}

	// Signal only: freeze and unfreeze are both audited with their reason.
	fc.Freeze("USR1 signal")
	if use() != 503 {
		t.Fatal("SIGUSR1 did not freeze")
	}
	frozenRows := f.waitRows(EventVaultFrozen, 2)
	if !strings.Contains(frozenRows[1].details, "USR1 signal") {
		t.Fatalf("VAULT_FROZEN row: %+v", frozenRows[1])
	}
	fc.Unfreeze("USR2 signal")
	f.waitRows(EventVaultUnfrozen, 2)
}

func TestFreezeAtStartupIsAuditedAndEnforced(t *testing.T) {
	file := filepath.Join(privateDir(t), "freeze")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) { o.FreezeFile = file })
	f.file = file
	c, m, _ := f.do("GET", "/v1/secrets?namespace=prod", f.alice, nil)
	wantFrozen(t, "list at start-up", c, m)
	rows := f.waitRows(EventVaultFrozen, 1)
	if !strings.Contains(rows[0].details, "frozen at start-up (freeze file "+file+")") {
		t.Fatalf("VAULT_FROZEN row: %+v", rows[0])
	}
}

// A freeze file that cannot be checked counts as present (fail closed).
func TestFreezeFileUncheckableFailsClosed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := filepath.Join(privateDir(t), "locked")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) { o.FreezeFile = filepath.Join(dir, "freeze") })
	if f.stack.Freeze.Frozen() {
		t.Fatal("frozen before the directory is locked")
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := os.Lstat(filepath.Join(dir, "freeze")); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Skipf("lstat in a mode-0 directory did not fail here: %v", err)
	}
	c, m, _ := f.do("GET", "/v1/secrets?namespace=prod", f.alice, nil)
	wantFrozen(t, "uncheckable freeze file", c, m)
}

func TestHookModeAndPolicyTTLWarning(t *testing.T) {
	f := newFreezeEnv(t, false, nil, func(o *StackOptions) { o.HookMode = "log" })
	if got := f.stack.Vault.HookID(); got != "log" {
		t.Fatalf("hook id %q", got)
	}
	f.seed("prod", "api", "v", false)
	if len(f.stack.PolicyWarnings) != 0 {
		t.Fatalf("warnings without ttl: %v", f.stack.PolicyWarnings)
	}
	var hookRow bool
	for _, r := range f.audit() {
		if r.action == "HOOK_WRITE" && strings.Contains(r.details, `"hook_id": "log"`) {
			hookRow = true
		}
	}
	if !hookRow {
		t.Fatalf("no HOOK_WRITE row from the log hook: %+v", f.audit())
	}

	ttl := newFreezeEnv(t, false, nil, func(o *StackOptions) {
		o.PolicyFile = writeFile(t, filepath.Join(t.TempDir(), "p.yaml"),
			"rules:\n  - {effect: allow, agent: \"*\", namespace: \"*\", purpose: \"*\", action: read, ttl: 60}\n"+
				"  - {effect: allow, agent: x, namespace: \"*\", purpose: \"*\", action: write}\n")
	})
	if len(ttl.stack.PolicyWarnings) != 1 || !strings.Contains(ttl.stack.PolicyWarnings[0], "ttl is ignored by the Go server") ||
		!strings.Contains(ttl.stack.PolicyWarnings[0], "1 rule(s)") {
		t.Fatalf("ttl warning: %v", ttl.stack.PolicyWarnings)
	}

	_, err := OpenStack(context.Background(), StackOptions{
		DBPath: filepath.Join(t.TempDir(), "v.db"), HookMode: "webhook", KDFParams: testKDF,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown hook mode") {
		t.Fatalf("hook mode webhook: %v", err)
	}
}

func TestFreezeControllerNilSafe(t *testing.T) {
	var fc *FreezeController
	if fc.Frozen() || fc.FreezeFile() != "" {
		t.Fatal("nil controller")
	}
	fc.Close()
	_ = fmt.Sprint(fc)
}

// privateDir returns a fresh 0700 directory, resolved: the freeze file's directory
// must not be writable by others (the test umask may be 002).
func privateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	// The server watches and reports the RESOLVED path (macOS /var ->
	// /private/var, Windows short names, a symlinked TMPDIR): compare with
	// that.
	r, err := filepath.EvalSymlinks(d)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

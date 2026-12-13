package handlers

// The honeytoken check the approval gate makes before it parks a set or revoke
// (RGT-548, PR #88 review): a failed lookup is logged, never silently skipped;
// the "already recorded" mark that stops the vault from tripping a second time
// is set only when the row was really written.

import (
	"bytes"
	"context"
	"database/sql"
	"log"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/kdf"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
	_ "modernc.org/sqlite"
)

type gateEnv struct {
	t    *testing.T
	v    *vault.Vault
	h    *Handlers
	b    *approval.Broker
	db   *sql.DB
	path string
}

func newGateEnv(t *testing.T) *gateEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v", "vault.db")
	v, err := vault.Open(context.Background(), vault.Config{
		DBPath: path, Provider: providerstest.NewMemory(), KDFParams: kdf.Params{MemoryCost: 1024, TimeCost: 1, Parallelism: 1},
		RateLimit: 1_000_000,
		PolicyYAML: `rules:
  - {effect: allow, agent: "*", namespace: "*", purpose: "*", action: "*"}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	if err := v.AddHoneytoken(context.Background(), "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	b := approval.NewBroker(approval.WithTimeout(10 * time.Second))
	h := &Handlers{Vault: v, Broker: b}
	h.SetGatedOps([]approval.GatedOp{approval.OpRevoke})
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &gateEnv{t: t, v: v, h: h, b: b, db: db, path: path}
}

// passGate runs the gate for a revoke of prod/decoy by "bot", has an operator
// approve whatever it parks, and returns the context the gate hands back.
func (e *gateEnv) passGate() context.Context {
	e.t.Helper()
	type res struct {
		ctx context.Context
		ok  bool
	}
	out := make(chan res, 1)
	go func() {
		r := httptest.NewRequest("POST", "/v1/secrets/prod/decoy/revoke", nil)
		r = r.WithContext(vault.WithDecoysHidden(approval.WithRequester(r.Context(), approval.Identity{TokenID: "tok-bot", Agent: "bot"})))
		ctx, ok := e.h.gate(httptest.NewRecorder(), r, approval.OpRevoke, "bot", "prod", "decoy", "", false, "*", "revoke")
		out <- res{ctx, ok}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if l := e.b.List(); len(l) == 1 {
			if err := e.b.ApproveBy(l[0].RequestID, "", approval.Approver{Name: "operator", Identity: approval.Identity{TokenID: "tok-op", Agent: "op"}}); err != nil {
				e.t.Fatal(err)
			}
			r := <-out
			if !r.ok {
				e.t.Fatal("the gate refused an approved request")
			}
			return r.ctx
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("the request was never parked")
	return nil
}

func (e *gateEnv) honeyRows() int {
	e.t.Helper()
	rows, err := e.v.AuditLog(context.Background(), -1)
	if err != nil {
		e.t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if r.Action == "HONEYTOKEN_TRIGGERED" {
			n++
		}
	}
	return n
}

// The row is written when the request is parked, and the approved operation
// does not write a second one.
func TestGateRecordsOnceWhenTheRowWasWritten(t *testing.T) {
	e := newGateEnv(t)
	ctx := e.passGate()
	if n := e.honeyRows(); n != 1 {
		t.Fatalf("rows after parking: %d, want 1", n)
	}
	if err := e.v.RevokeSecret(ctx, "prod", "decoy", "bot"); err != nil {
		t.Fatal(err)
	}
	if n := e.honeyRows(); n != 1 {
		t.Fatalf("rows after the approved revoke: %d, want still 1", n)
	}
}

// If the audit write fails when the request is parked, the gate must NOT mark
// the request as recorded: the vault then writes the row when the approved
// operation runs, so the touch is not lost for good.
func TestGateDoesNotMarkRecordedWhenTheWriteFailed(t *testing.T) {
	e := newGateEnv(t)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(log.Writer())
	if _, err := e.db.Exec(`CREATE TRIGGER fail_honey BEFORE INSERT ON audit_logs WHEN NEW.action = 'HONEYTOKEN_TRIGGERED'
		BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	ctx := e.passGate()
	if n := e.honeyRows(); n != 0 {
		t.Fatalf("rows with the audit write failing: %d", n)
	}
	if !strings.Contains(logs.String(), "could not be written before approval") {
		t.Errorf("the failure was not logged: %q", logs.String())
	}
	if _, err := e.db.Exec(`DROP TRIGGER fail_honey`); err != nil {
		t.Fatal(err)
	}
	if err := e.v.RevokeSecret(ctx, "prod", "decoy", "bot"); err != nil {
		t.Fatal(err)
	}
	if n := e.honeyRows(); n != 1 {
		t.Fatalf("rows after the approved revoke: %d, want 1 (the vault must write the row the gate could not)", n)
	}
}

// A failed lookup is logged (and the request goes on); it is never skipped in
// silence.
func TestGateLogsAFailedLookup(t *testing.T) {
	e := newGateEnv(t)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(log.Writer())
	if _, err := e.db.Exec(`ALTER TABLE honeytokens RENAME TO honeytokens_gone`); err != nil {
		t.Fatal(err)
	}
	e.passGate() // parks and is approved as usual
	if !strings.Contains(logs.String(), "honeytoken lookup before approval failed") || !strings.Contains(logs.String(), "event=revoke") {
		t.Fatalf("the failed lookup was not logged: %q", logs.String())
	}
}

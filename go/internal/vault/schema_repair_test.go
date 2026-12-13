package vault

// RGT-563 follow-up: a schema repair on open is shown to the operator (a
// WARNING per entry) and recorded (one SCHEMA_REPAIRED audit row).

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	_ "modernc.org/sqlite"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestOpenReportsSchemaRepair(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)
	cfg := Config{
		DBPath:     filepath.Join(dir, "vault.db"),
		Provider:   providerstest.NewMemoryFixed(key),
		PolicyYAML: allowAllPolicy,
	}
	v := openT(t, cfg)
	if rows, err := v.AuditLog(context.Background(), -1); err != nil {
		t.Fatal(err)
	} else {
		for _, r := range rows {
			if r.Action == SchemaRepairedEvent {
				t.Fatalf("a healthy open wrote %s", SchemaRepairedEvent)
			}
		}
	}
	_ = v.Close()

	// An earlier build crashed between 0005's ALTER and its bookkeeping row.
	db, err := sql.Open("sqlite", cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM schema_migrations WHERE version = 5"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	var logs lockedBuf
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	cfg.Provider = providerstest.NewMemoryFixed(key)
	v2 := openT(t, cfg)
	rows, err := v2.AuditLog(context.Background(), -1)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, r := range rows {
		if r.Action == SchemaRepairedEvent {
			found = append(found, r.Details.String)
			if !r.AgentID.Valid || r.AgentID.String != SystemAgent {
				t.Errorf("repair row agent = %v, want %q", r.AgentID, SystemAgent)
			}
		}
	}
	if len(found) != 1 || !strings.Contains(found[0], "0005_audit_agent_id.sql") || !strings.Contains(found[0], "agent_id") {
		t.Fatalf("SCHEMA_REPAIRED rows = %q", found)
	}
	out := logs.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "0005_audit_agent_id.sql") {
		t.Errorf("no WARNING naming the repaired migration:\n%s", out)
	}
	if ok, err := v2.VerifyAuditChain(context.Background()); err != nil || !ok {
		t.Errorf("audit chain after the repair row: %v %v", ok, err)
	}

	// Repaired once: the next open is clean and writes nothing more.
	_ = v2.Close()
	cfg.Provider = providerstest.NewMemoryFixed(key)
	v3 := openT(t, cfg)
	rows, _ = v3.AuditLog(context.Background(), -1)
	n := 0
	for _, r := range rows {
		if r.Action == SchemaRepairedEvent {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d SCHEMA_REPAIRED rows after a second open, want 1", n)
	}
}

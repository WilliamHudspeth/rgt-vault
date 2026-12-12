package vault

import (
	"context"
	"testing"
)

// RGT-540: RecordHoneytokenAccess reports a hit even when the audit write
// fails, so the server can still raise the alarm; IsHoneytoken is
// read-only.
func TestRecordHoneytokenAccessReportsHitWhenAuditFails(t *testing.T) {
	v, _ := newVault(t, "")
	ctx := context.Background()
	if err := v.AddHoneytoken(ctx, "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	before, err := v.AuditLog(ctx, -1)
	if err != nil {
		t.Fatal(err)
	}
	if hit, err := v.IsHoneytoken(ctx, "prod", "decoy"); err != nil || !hit {
		t.Fatalf("IsHoneytoken: %v %v", hit, err)
	}
	if hit, _ := v.IsHoneytoken(ctx, "prod", "real"); hit {
		t.Fatal("a plain name is a honeytoken")
	}
	if hit, _ := v.IsHoneytoken(ctx, "bad ns!", "x"); hit {
		t.Fatal("invalid parameters are a honeytoken")
	}
	if after, _ := v.AuditLog(ctx, -1); len(after) != len(before) {
		t.Fatal("IsHoneytoken wrote to the audit log")
	}

	if hit, err := v.RecordHoneytokenAccess(ctx, "prod", "decoy", "alice", "p"); err != nil || !hit {
		t.Fatalf("record: %v %v", hit, err)
	}
	if hit, err := v.RecordHoneytokenAccess(ctx, "prod", "real", "alice", "p"); err != nil || hit {
		t.Fatalf("record of a plain name: %v %v", hit, err)
	}

	// Make every audit insert fail (test-only trigger on a throw-away DB).
	if _, err := v.aux.ExecContext(ctx,
		"CREATE TRIGGER fail_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(FAIL, 'audit disabled'); END"); err != nil {
		t.Fatal(err)
	}
	hit, err := v.RecordHoneytokenAccess(ctx, "prod", "decoy", "alice", "p")
	if err == nil || !hit {
		t.Fatalf("with a failing audit write: hit=%v err=%v, want hit=true and an error", hit, err)
	}
}

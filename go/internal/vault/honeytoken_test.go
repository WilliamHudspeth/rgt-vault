package vault

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/validation"
)

// TestHoneytokenRegistryAudit pins the audit rows, validation, ordering and
// duplicate/remove semantics of the registry (RGT-538).
func TestHoneytokenRegistryAudit(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t, allowAllPolicy)

	if err := v.AddHoneytoken(ctx, "prod", "AWS_ROOT"); err != nil {
		t.Fatal(err)
	}
	checkRows(t, lastAudit(t, v, 1), []wantRow{
		{action: "HONEYTOKEN_ADDED", name: "AWS_ROOT", details: "Registered honeytoken in prod"},
	})
	// A repeat leaves one entry but is still audited.
	if err := v.AddHoneytoken(ctx, "prod", "AWS_ROOT"); err != nil {
		t.Fatal(err)
	}
	checkRows(t, lastAudit(t, v, 2), []wantRow{
		{action: "HONEYTOKEN_ADDED", name: "AWS_ROOT", details: "Registered honeytoken in prod"},
		{action: "HONEYTOKEN_ADDED", name: "AWS_ROOT", details: "Registered honeytoken in prod"},
	})
	if err := v.AddHoneytoken(ctx, "default", "alpha"); err != nil {
		t.Fatal(err)
	}
	hs, err := v.ListHoneytokens(ctx)
	if err != nil || len(hs) != 2 || hs[0].Namespace != "default" || hs[0].Name != "alpha" || hs[1].Namespace != "prod" {
		t.Fatalf("list = %+v, %v", hs, err)
	}

	// Same validation as secrets; a rejected name writes nothing.
	before := len(auditRows(t, v))
	for _, c := range [][2]string{{"prod", "bad/name"}, {"prod", ""}, {"Bad NS", "x"}} {
		err := v.AddHoneytoken(ctx, c[0], c[1])
		var ve *validation.Error
		if !errors.As(err, &ve) {
			t.Errorf("add %q/%q: %v, want a validation error", c[0], c[1], err)
		}
		if _, err := v.RemoveHoneytoken(ctx, c[0], c[1]); err == nil {
			t.Errorf("remove %q/%q accepted", c[0], c[1])
		}
	}
	if got := len(auditRows(t, v)); got != before {
		t.Fatalf("rejected names wrote %d audit rows", got-before)
	}

	// Remove: audited when a row went, silent when none did.
	ok, err := v.RemoveHoneytoken(ctx, "prod", "AWS_ROOT")
	if err != nil || !ok {
		t.Fatalf("remove = %v, %v", ok, err)
	}
	checkRows(t, lastAudit(t, v, 1), []wantRow{
		{action: "HONEYTOKEN_REMOVED", name: "AWS_ROOT", details: "Removed honeytoken from prod"},
	})
	n := len(auditRows(t, v))
	if ok, err := v.RemoveHoneytoken(ctx, "prod", "AWS_ROOT"); err != nil || ok {
		t.Fatalf("second remove = %v, %v", ok, err)
	}
	if len(auditRows(t, v)) != n {
		t.Fatal("removing a missing honeytoken wrote an audit row")
	}
	mustVerify(t, v)
}

// TestHoneytokenRefusesExistingSecret: a decoy over a real secret would make
// it unreadable (checkHoneytoken runs before the fetch), so add refuses it
// and writes nothing. The reverse order (a secret written over an existing
// decoy) is allowed, as in Python: the decoy wins and the read is refused.
func TestHoneytokenRefusesExistingSecret(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t, allowAllPolicy)
	set(t, v, "prod", "db", "hunter2")

	before := len(auditRows(t, v))
	err := v.AddHoneytoken(ctx, "prod", "db")
	var ve *validation.Error
	if !errors.As(err, &ve) || !strings.Contains(err.Error(), "existing secret") {
		t.Fatalf("add over a real secret: %v", err)
	}
	if len(auditRows(t, v)) != before {
		t.Fatal("a refused add wrote an audit row")
	}
	if hs, _ := v.ListHoneytokens(ctx); len(hs) != 0 {
		t.Fatalf("refused add registered %+v", hs)
	}
	if got, err := get(t, v, "prod", "db", 0); err != nil || got != "hunter2" {
		t.Fatalf("real secret unreadable after refused add: %q, %v", got, err)
	}
	// Another namespace's name is independent.
	if err := v.AddHoneytoken(ctx, "other", "db"); err != nil {
		t.Fatal(err)
	}

	// A secret written over an existing decoy: the decoy wins.
	set(t, v, "other", "db", "x")
	if _, err := get(t, v, "other", "db", 0); !errors.Is(err, ErrHoneytoken) {
		t.Fatalf("read of a secret that shares a decoy's name: %v, want ErrHoneytoken", err)
	}
}

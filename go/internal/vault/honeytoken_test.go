package vault

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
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
// decoy) is refused too (RGT-548): the write trips the wire and stores nothing.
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

	// A secret written over an existing decoy is refused and trips the wire.
	err = v.SetSecret(ctx, SetSecretRequest{Name: "db", Namespace: "other", Agent: SystemAgent, Value: []byte("x")})
	if !errors.Is(err, ErrHoneytoken) {
		t.Fatalf("write over a decoy: %v, want ErrHoneytoken", err)
	}
	if _, _, err := v.store.GetSecret(ctx, "other", "db", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the refused write stored a row: %v", err)
	}
}

// RGT-548: every vault entry point that takes a secret name trips the wire on
// a decoy: lease, fingerprint, SetSecret and RevokeSecret. Each writes one
// HONEYTOKEN_TRIGGERED row (severity critical, the agent and purpose), is
// refused with ErrHoneytoken (a PermissionError, never the "denied" or "not
// found" answer a real name gets), changes nothing, and fires whether or not
// the policy would have allowed the operation, and before it is consulted
// (a probe from a namespace the agent cannot touch is still a probe).
func TestHoneytokenTripsOnEveryNamedEntryPoint(t *testing.T) {
	ctx := context.Background()
	const policy = `rules:
  - {effect: allow, agent: "*", namespace: open, purpose: "*", action: "*"}
`
	v, _ := newVault(t, policy)
	for _, ns := range []string{"open", "closed"} {
		if err := v.AddHoneytoken(ctx, ns, "decoy"); err != nil {
			t.Fatal(err)
		}
	}
	set(t, v, "open", "real", "value")

	type op struct {
		name    string
		purpose string // the purpose recorded in the row
		run     func(ns string) error
	}
	ops := []op{
		{"lease", "p", func(ns string) error {
			return v.Lease(ctx, LeaseRequest{Name: "decoy", Namespace: ns, Agent: "bot", Purpose: "p"},
				func([]byte) error { t.Fatal("decoy leased"); return nil })
		}},
		{"fingerprint", "fingerprint", func(ns string) error {
			_, err := v.Fingerprint(ctx, ns, "decoy", 0)
			return err
		}},
		{"set", "write", func(ns string) error {
			return v.SetSecret(ctx, SetSecretRequest{Name: "decoy", Namespace: ns, Agent: "bot", Value: []byte("x")})
		}},
		{"set with purpose", "ci", func(ns string) error {
			return v.SetSecret(ctx, SetSecretRequest{Name: "decoy", Namespace: ns, Agent: "bot", Purpose: "ci", Value: []byte("x")})
		}},
		{"revoke", "revoke", func(ns string) error { return v.RevokeSecret(ctx, ns, "decoy", "bot") }},
	}
	for _, o := range ops {
		for _, ns := range []string{"open", "closed"} {
			t.Run(o.name+"/"+ns, func(t *testing.T) {
				before := len(auditRows(t, v))
				err := o.run(ns)
				if !errors.Is(err, ErrHoneytoken) || !errors.Is(err, ErrPermission) || errors.Is(err, ErrPolicyDenied) {
					t.Fatalf("err = %v, want a honeytoken PermissionError", err)
				}
				var rows []store.AuditRow
				for _, r := range auditRows(t, v)[before:] {
					// The hook consultation (HOOK_*) is audited before the
					// check; nothing else may be: no policy denial, lease,
					// write or revoke row.
					if !strings.HasPrefix(r.Action, "HOOK_") {
						rows = append(rows, r)
					}
				}
				if len(rows) != 1 || rows[0].Action != "HONEYTOKEN_TRIGGERED" || rows[0].SecretName.String != "decoy" {
					t.Fatalf("audit rows = %+v, want exactly one HONEYTOKEN_TRIGGERED for decoy", rows)
				}
				d := rows[0].Details.String
				for _, want := range []string{`"severity": "critical"`, `"namespace": "` + ns + `"`, `"purpose": "` + o.purpose + `"`} {
					if !strings.Contains(d, want) {
						t.Errorf("details %s lack %s", d, want)
					}
				}
			})
		}
	}
	// Nothing was written, revoked or listed.
	if _, _, err := v.store.GetSecret(ctx, "open", "decoy", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a decoy name holds a secret now: %v", err)
	}
	if got, err := get(t, v, "open", "real", 0); err != nil || got != "value" {
		t.Fatalf("a real secret was disturbed: %q, %v", got, err)
	}
	list, err := v.ListSecrets(ctx, ListRequest{Namespace: "open", Agent: "bot"})
	if err != nil || len(list) != 1 || list[0].Name != "real" {
		t.Fatalf("list = %+v, %v; a decoy must never be listed", list, err)
	}
	// ListSecrets takes no name: it trips nothing.
	if n := countHoney(auditRows(t, v)); n != len(ops)*2 {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows = %d, want %d", n, len(ops)*2)
	}
	mustVerify(t, v)
}

// A real name next to a decoy is untouched: set and revoke work as before.
func TestHoneytokenDoesNotAffectOtherNames(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t, allowAllPolicy)
	if err := v.AddHoneytoken(ctx, "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	set(t, v, "prod", "real", "v1")
	if err := v.RevokeSecret(ctx, "prod", "real", SystemAgent); err != nil {
		t.Fatal(err)
	}
	if n := countHoney(auditRows(t, v)); n != 0 {
		t.Fatalf("a real name tripped the wire %d times", n)
	}
}

func countHoney(rows []store.AuditRow) int {
	n := 0
	for _, r := range rows {
		if r.Action == "HONEYTOKEN_TRIGGERED" {
			n++
		}
	}
	return n
}

// RGT-555 (review LOW-2): on a context marked WithDecoysHidden a decoy trips
// the wire and then takes the course a missing name takes: the policy denies
// it like any name, otherwise lease and fingerprint answer ErrNotFound and
// revoke is a no-op. Set cannot hide a decoy and keeps refusing it.
func TestHoneytokenHiddenTakesTheCourseOfAMissingName(t *testing.T) {
	const policy = `rules:
  - {effect: allow, agent: "*", namespace: open, purpose: "*", action: "*"}
`
	ctx := WithDecoysHidden(context.Background())
	v, _ := newVault(t, policy)
	for _, ns := range []string{"open", "closed"} {
		if err := v.AddHoneytoken(ctx, ns, "decoy"); err != nil {
			t.Fatal(err)
		}
	}
	lease := func(ns, name string) error {
		return v.Lease(ctx, LeaseRequest{Name: name, Namespace: ns, Agent: "bot", Purpose: "p"},
			func([]byte) error { t.Fatal("leased"); return nil })
	}
	fp := func(ns, name string) error { _, err := v.Fingerprint(ctx, ns, name, 0); return err }
	revoke := func(ns, name string) error { return v.RevokeSecret(ctx, ns, name, "bot") }
	trips := func() int { return countHoney(auditRows(t, v)) }

	for _, c := range []struct {
		name   string
		run    func(ns, name string) error
		policy bool // the vault itself applies the policy (fingerprint leaves it to the server)
	}{{"lease", lease, true}, {"fingerprint", fp, false}, {"revoke", revoke, true}} {
		t.Run(c.name, func(t *testing.T) {
			before := trips()
			// Allowed namespace: what a missing name gets.
			got, want := c.run("open", "decoy"), c.run("open", "missing")
			if (got == nil) != (want == nil) || (got != nil && (got.Error() != want.Error() && !strings.Contains(want.Error(), "'open/missing'"))) {
				t.Fatalf("decoy %v, missing name %v", got, want)
			}
			if got != nil && (!errors.Is(got, ErrNotFound) || errors.Is(got, ErrHoneytoken) || errors.Is(got, ErrPermission)) {
				t.Fatalf("decoy answered %v, want ErrNotFound", got)
			}
			// Denied namespace: the denial.
			got, want = c.run("closed", "decoy"), c.run("closed", "missing")
			kind := ErrNotFound
			if c.policy {
				kind = ErrPolicyDenied
			}
			if got == nil || want == nil || !errors.Is(got, kind) || !errors.Is(want, kind) || errors.Is(got, ErrHoneytoken) {
				t.Fatalf("decoy %v, missing name %v: want %v for both", got, want, kind)
			}
			if n := trips() - before; n != 2 {
				t.Fatalf("HONEYTOKEN_TRIGGERED rows = %d, want 2 (one per decoy request)", n)
			}
		})
	}
	// Set cannot hide it.
	err := v.SetSecret(ctx, SetSecretRequest{Name: "decoy", Namespace: "open", Agent: "bot", Value: []byte("x")})
	if !errors.Is(err, ErrHoneytoken) {
		t.Fatalf("set over a decoy: %v, want ErrHoneytoken", err)
	}
	// A hidden revoke of a decoy revokes nothing, not even a secret that
	// shares its name (an import can create one).
	if _, err := v.store.SetSecret(ctx, store.SetSecretParams{Namespace: "open", Name: "decoy", Ciphertext: []byte("x"), DEKVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if err := revoke("open", "decoy"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.store.GetSecret(ctx, "open", "decoy", ""); err != nil {
		t.Fatalf("a hidden decoy revoke changed a row: %v", err)
	}
}

// A secret row that shares a decoy's name (an import can produce one;
// AddHoneytoken refuses it, the raw store call does not) must never be
// handed out, hashed, or revoked by a hidden decoy request (review LOW-5).
func TestHoneytokenHiddenNeverServesARowUnderADecoyName(t *testing.T) {
	ctx := WithDecoysHidden(context.Background())
	v, _ := newVault(t, allowAllPolicy)
	set(t, v, "prod", "shared", "real-value")
	if err := v.store.AddHoneytoken(ctx, "prod", "shared"); err != nil { // after the secret exists
		t.Fatal(err)
	}
	err := v.Lease(ctx, LeaseRequest{Name: "shared", Namespace: "prod", Agent: "bot", Purpose: "p"},
		func(b []byte) error { t.Fatalf("a decoy leased %q", b); return nil })
	if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrHoneytoken) {
		t.Fatalf("lease: %v, want ErrNotFound", err)
	}
	for _, ver := range []int64{0, 1} {
		err = v.Lease(ctx, LeaseRequest{Name: "shared", Namespace: "prod", Agent: "bot", Purpose: "p", Version: ver},
			func([]byte) error { t.Fatal("leased"); return nil })
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("lease version %d: %v", ver, err)
		}
		if fp, err := v.Fingerprint(ctx, "prod", "shared", ver); !errors.Is(err, ErrNotFound) || fp != "" {
			t.Fatalf("fingerprint version %d: %q, %v", ver, fp, err)
		}
	}
	if err := v.RevokeSecret(ctx, "prod", "shared", "bot"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.store.GetSecret(context.Background(), "prod", "shared", ""); err != nil {
		t.Fatalf("the hidden revoke changed the row: %v", err)
	}
	// Without the mark the same requests are plain honeytoken refusals.
	err = v.Lease(context.Background(), LeaseRequest{Name: "shared", Namespace: "prod", Agent: "bot", Purpose: "p"},
		func([]byte) error { t.Fatal("leased"); return nil })
	if !errors.Is(err, ErrHoneytoken) {
		t.Fatalf("unhidden lease: %v", err)
	}
}

// A hidden decoy writes one HONEYTOKEN_TRIGGERED row and no other audit row
// than a missing name does (denied: one row; allowed: the lookup's none, here
// none), and raises the alert once; WithHoneytokenRecorded skips both the
// second row and the second alert (review LOW-2 and the double-row nit).
func TestHoneytokenAlertAndRecordedMark(t *testing.T) {
	var trips []HoneytokenTrip
	prov := providerstest.NewMemory()
	v := openT(t, Config{
		DBPath: filepath.Join(t.TempDir(), "v", "vault.db"), Provider: prov, PolicyYAML: allowAllPolicy,
		OnHoneytoken: func(_ context.Context, tr HoneytokenTrip) { trips = append(trips, tr) },
	})
	ctx := WithDecoysHidden(context.Background())
	if err := v.AddHoneytoken(ctx, "prod", "decoy"); err != nil {
		t.Fatal(err)
	}
	_ = v.RevokeSecret(ctx, "prod", "decoy", "bot")
	_ = v.Lease(ctx, LeaseRequest{Name: "decoy", Namespace: "prod", Agent: "bot", Purpose: "p"}, func([]byte) error { return nil })
	_, _ = v.Fingerprint(ctx, "prod", "decoy", 0)
	if len(trips) != 3 || trips[0] != (HoneytokenTrip{"prod", "decoy", "bot", "revoke"}) ||
		trips[1].Purpose != "p" || trips[2].Purpose != "fingerprint" {
		t.Fatalf("alerts = %+v", trips)
	}
	if n := countHoney(auditRows(t, v)); n != 3 {
		t.Fatalf("rows = %d", n)
	}
	// Already recorded by an earlier step: no new row, no new alert.
	rec := WithHoneytokenRecorded(ctx)
	_ = v.RevokeSecret(rec, "prod", "decoy", "bot")
	err := v.SetSecret(rec, SetSecretRequest{Name: "decoy", Namespace: "prod", Agent: "bot", Value: []byte("x")})
	if !errors.Is(err, ErrHoneytoken) {
		t.Fatalf("set: %v", err)
	}
	if len(trips) != 3 || countHoney(auditRows(t, v)) != 3 {
		t.Fatalf("a recorded request tripped again: %d alerts, %d rows", len(trips), countHoney(auditRows(t, v)))
	}
	// An alert-off context writes the row, leaves the alert to the caller.
	_ = v.RevokeSecret(WithoutHoneytokenAlert(ctx), "prod", "decoy", "bot")
	if len(trips) != 3 || countHoney(auditRows(t, v)) != 4 {
		t.Fatalf("alert-off: %d alerts, %d rows", len(trips), countHoney(auditRows(t, v)))
	}
}

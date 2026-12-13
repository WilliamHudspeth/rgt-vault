package vault

// RGT-562: a stale handle must never destroy the keychain.json.new of a
// rotation another process committed. Every case here uses the REAL providers
// (the file provider with its <key>.prev and <key>.lock, the keyring provider
// over a fake backend), because the data loss needed their rotation state.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
)

// TestStaleHandleRotationKeepsPendingNew is the RGT-562 reproduction: handle A
// is open; process B rotates, commits the database epoch and dies before the
// rename of keychain.json.new; A (a `serve` handle taking POST /v1/rotate)
// then rotates. A must refuse, leave keychain.json.new alone, and a re-open
// must complete B's rotation with no secret lost. On master, A deleted the
// .new and the vault no longer opened ("Rollback attack detected!").
func TestStaleHandleRotationKeepsPendingNew(t *testing.T) {
	for _, k := range realProviders() {
		for _, first := range []rotateOp{opMaster, opDEK} {
			for _, stale := range []rotateOp{opMaster, opDEK} {
				t.Run(k.name+"/"+first.name+"-then-stale-"+stale.name, func(t *testing.T) {
					dir := t.TempDir()
					a := mustOpenReal(t, dir, k) // the long-lived handle
					set(t, a, "ns", "s1", "value-1")
					set(t, a, "ns", "s2", "value-2")

					b := mustOpenReal(t, dir, k)
					b.testBeforeSwap = func() error { return errors.New("kill -9 here") }
					if err := first.run(b); !errors.Is(err, ErrInconsistent) {
						t.Fatalf("B's %s rotation: want ErrInconsistent (killed before the rename), got %v", first.name, err)
					}
					_ = b.Close() // B is gone: its epoch commit stands, its .new is pending
					newPath := a.KeychainPath() + ".new"
					pending, err := os.ReadFile(newPath)
					if err != nil {
						t.Fatalf("no pending .new after B: %v", err)
					}

					err = stale.run(a) // A still believes the old epoch
					if err == nil {
						t.Fatal("a stale handle rotated: it must refuse")
					}
					if strings.Contains(err.Error(), "Rollback attack") {
						t.Fatalf("a stale handle is not a rollback attack, but the error says so: %v", err)
					}
					if !strings.Contains(err.Error(), "re-open") {
						t.Fatalf("the refusal must tell the operator to re-open the vault: %v", err)
					}
					got, rerr := os.ReadFile(newPath)
					if rerr != nil || string(got) != string(pending) {
						t.Fatalf("the stale handle overwrote or deleted the pending keychain.json.new: %v", rerr)
					}
					_ = a.Close()

					v, err := openReal(t, dir, k)
					if err != nil {
						t.Fatalf("the vault no longer opens after a stale-handle rotation: %v", err)
					}
					defer func() { _ = v.Close() }()
					for n, want := range map[string]string{"s1": "value-1", "s2": "value-2"} {
						if got, err := get(t, v, "ns", n, 0); err != nil || got != want {
							t.Errorf("LOST %s: %q %v", n, got, err)
						}
					}
					if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
						t.Error("the re-open did not complete the pending rotation")
					}
					mustVerify(t, v)
				})
			}
		}
	}
}

// A real rollback (keychain.json older than the database epoch, no pending
// .new to complete) keeps the rollback message and still fails closed.
func TestRealRollbackKeepsRollbackMessage(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			v := mustOpenReal(t, dir, k)
			set(t, v, "ns", "s", "x")
			old, err := os.ReadFile(v.KeychainPath())
			if err != nil {
				t.Fatal(err)
			}
			if err := v.RotateDEK(context.Background()); err != nil {
				t.Fatal(err)
			}
			_ = v.Close()
			if err := os.WriteFile(filepath.Join(dir, "keychain.json"), old, 0o600); err != nil { // attacker restores the old keychain
				t.Fatal(err)
			}
			_, err = openReal(t, dir, k)
			if !errors.Is(err, keychain.ErrRollback) || !strings.Contains(err.Error(), "Rollback attack detected") {
				t.Fatalf("a real rollback must fail closed with the rollback message: %v", err)
			}
		})
	}
}

// A handle opened BEFORE a RotateMaster that switched the master but died
// before its epoch commit (the database epoch still equals the handle's):
// keychain.json no longer opens under the provider's new master, and the
// .new holds the only wrap under it. Neither rotation may touch it.
func TestRotationRefusedWhileMasterSwitchPending(t *testing.T) {
	for _, k := range realProviders() {
		for _, stale := range []rotateOp{opMaster, opDEK} {
			t.Run(k.name+"/"+stale.name, func(t *testing.T) {
				dir := t.TempDir()
				a := mustOpenReal(t, dir, k)
				set(t, a, "ns", "s", "value")
				b := mustOpenReal(t, dir, k)
				b.testMasterPreCommit = func() error { return errors.New("kill -9 here") }
				if err := b.RotateMaster(context.Background()); err == nil {
					t.Fatal("B's rotation should have been interrupted")
				}
				_ = b.Close()
				newPath := a.KeychainPath() + ".new"
				pending, err := os.ReadFile(newPath)
				if err != nil {
					t.Fatal(err)
				}
				err = stale.run(a)
				if !errors.Is(err, ErrRotationPending) || !strings.Contains(err.Error(), "re-open the vault to complete it") {
					t.Fatalf("want ErrRotationPending naming the re-open, got %v", err)
				}
				if got, rerr := os.ReadFile(newPath); rerr != nil || string(got) != string(pending) {
					t.Fatalf("pending .new touched: %v", rerr)
				}
				_ = a.Close()
				v := mustOpenReal(t, dir, k) // completes B's rotation
				defer func() { _ = v.Close() }()
				if got, err := get(t, v, "ns", "s", 0); err != nil || got != "value" {
					t.Fatalf("LOST: %q %v", got, err)
				}
				if v.KeyEpoch() != 2 {
					t.Fatalf("epoch %d, want 2", v.KeyEpoch())
				}
			})
		}
	}
}

// A .new left by a rotation that never committed (keychain.json still the
// committed state) is replaced by the next rotation; one that is not
// provably that is never touched (the tests above).
func TestRotationReplacesLeftoverNew(t *testing.T) {
	for _, k := range realProviders() {
		for _, op := range []rotateOp{opMaster, opDEK} {
			t.Run(k.name+"/"+op.name, func(t *testing.T) {
				dir := t.TempDir()
				v := mustOpenReal(t, dir, k)
				defer func() { _ = v.Close() }()
				set(t, v, "ns", "s", "value")
				newPath := v.KeychainPath() + ".new"
				// What a RotateDEK killed before its commit leaves: a keychain
				// at the next epoch with a different DEK, under the same master.
				master, err := v.provider.GetMasterSecret()
				if err != nil {
					t.Fatal(err)
				}
				junk := keychain.New(newPath)
				if _, err := junk.Initialize(master, v.vaultID, v.keyEpoch+1, testParams); err != nil {
					t.Fatal(err)
				}
				if err := op.run(v); err != nil {
					t.Fatalf("rotation over a leftover .new: %v", err)
				}
				if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal(".new still there after a clean rotation")
				}
				if got, err := get(t, v, "ns", "s", 0); err != nil || got != "value" {
					t.Fatalf("%q %v", got, err)
				}
				_ = v.Close()
				v2 := mustOpenReal(t, dir, k)
				defer func() { _ = v2.Close() }()
				if got, err := get(t, v2, "ns", "s", 0); err != nil || got != "value" {
					t.Fatalf("after re-open: %q %v", got, err)
				}
			})
		}
	}
}

// A rotation that fails before its commit removes only a .new it made.
func TestAbortedRotationLeavesNoNewAndKeepsForeignNew(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			v := mustOpenReal(t, dir, k)
			defer func() { _ = v.Close() }()
			set(t, v, "ns", "s", "value")
			newPath := v.KeychainPath() + ".new"
			v.testRewriteRow = func(int) error { return errors.New("injected failure") }
			if err := v.RotateDEK(context.Background()); err == nil {
				t.Fatal("must fail")
			}
			v.testRewriteRow = nil
			if _, err := os.Stat(newPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("an aborted rotation left its own .new behind")
			}
			// A .new that appears (another process) while this handle is
			// stale is not removed by the aborted epoch check.
			a := mustOpenReal(t, dir, k)
			if err := a.RotateDEK(context.Background()); err != nil {
				t.Fatal(err)
			}
			foreign := []byte("not ours")
			if err := os.WriteFile(newPath, foreign, 0o600); err != nil {
				t.Fatal(err)
			}
			_ = a.Close()
			if err := v.RotateDEK(context.Background()); !errors.Is(err, ErrStaleHandle) {
				t.Fatalf("want ErrStaleHandle, got %v", err)
			}
			if got, _ := os.ReadFile(newPath); string(got) != string(foreign) {
				t.Fatal("a refused stale-handle rotation deleted a .new it did not create")
			}
		})
	}
}

// The stale-handle refusal is accurate and maps to ErrInconsistent (HTTP 503).
func TestStaleHandleRefusalText(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	a := mustOpenReal(t, dir, k)
	defer func() { _ = a.Close() }()
	b := mustOpenReal(t, dir, k)
	if err := b.RotateDEK(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	err := a.RotateMaster(context.Background())
	if !errors.Is(err, ErrStaleHandle) || !errors.Is(err, ErrInconsistent) || errors.Is(err, ErrRotationPending) {
		t.Fatalf("got %v", err)
	}
	for _, bad := range []string{"Rollback", "attack"} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("misleading wording %q in %v", bad, err)
		}
	}
	if !strings.Contains(err.Error(), "stale") || !strings.Contains(err.Error(), "re-open the vault") {
		t.Fatalf("got %v", err)
	}
}

// Open removes the temp files a killed key rotation left beside the key.
func TestOpenCleansOrphanKeyTempFiles(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	v := mustOpenReal(t, dir, k)
	set(t, v, "ns", "s", "value")
	_ = v.Close()
	old := time.Now().Add(-time.Minute)
	var orphans []string
	for _, n := range []string{".master.key.tmp-0011223344556677", ".master.key.prev.vault-id.tmp-8899aabbccddeeff"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, old, old)
		orphans = append(orphans, p)
	}
	v = mustOpenReal(t, dir, k)
	defer func() { _ = v.Close() }()
	for _, p := range orphans {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived the open", p)
		}
	}
	if got, err := get(t, v, "ns", "s", 0); err != nil || got != "value" {
		t.Fatalf("%q %v", got, err)
	}
}

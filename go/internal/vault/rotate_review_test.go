package vault

// RGT-562 review follow-ups: late installers, the admitted window, stale
// writers. Every case here failed before the fix that goes with it.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func dirNames(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func checkNoLoss(t *testing.T, dir string, k provKind, want map[string]string) {
	t.Helper()
	v, err := openReal(t, dir, k)
	if err != nil {
		t.Fatalf("THE VAULT NO LONGER OPENS: %v (dir %v)", err, dirNames(dir))
	}
	defer func() { _ = v.Close() }()
	for n, w := range want {
		if got, err := get(t, v, "ns", n, 0); err != nil || got != w {
			t.Errorf("LOST %s: %q %v", n, got, err)
		}
	}
	mustVerify(t, v)
}

// HIGH-1: B commits a rotation and is paused before its rename (testBeforeSwap).
// C opens (completing B's rotation), starts its own rotation (its .new is on
// disk, uncommitted) and dies before its commit. B resumes: its install must not
// rename C's uncommitted .new over keychain.json.
func TestLateInstallDoesNotAdoptUncommittedNew(t *testing.T) {
	for _, k := range realProviders() {
		for _, cOp := range []rotateOp{opDEK, opMaster} {
			for _, bOp := range []rotateOp{opDEK, opMaster} {
				t.Run(k.name+"/B-"+bOp.name+"/C-"+cOp.name, func(t *testing.T) {
					dir := t.TempDir()
					v0 := mustOpenReal(t, dir, k)
					set(t, v0, "ns", "s1", "value-1")
					set(t, v0, "ns", "s2", "value-2")
					_ = v0.Close()

					b := mustOpenReal(t, dir, k)
					bPaused, bGo, bDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
					b.testBeforeSwap = func() error { close(bPaused); <-bGo; return nil }
					go func() { bDone <- bOp.run(b) }()
					<-bPaused

					c := mustOpenReal(t, dir, k) // completes B's committed rotation
					var once sync.Once
					release := func() { once.Do(func() { close(bGo) }) }
					killed := errors.New("C killed before its commit")
					switch cOp.name {
					case "dek":
						c.testRewriteRow = func(n int) error {
							if n == 0 {
								release() // B now waits for the write lock C holds
								return killed
							}
							return nil
						}
					case "master":
						c.testMasterPreCommit = func() error { release(); return killed }
					}
					cErr := cOp.run(c)
					release()
					bErr := <-bDone
					t.Logf("B: %v; C: %v", bErr, cErr)
					_ = b.Close()
					_ = c.Close()
					checkNoLoss(t, dir, k, map[string]string{"s1": "value-1", "s2": "value-2"})
				})
			}
		}
	}
}

// HIGH-1 through Open's recovery path: C's Open is about to install a rotation
// B committed, is paused, and D (another open) completes it and starts a rotation
// of its own that dies before its commit.
func TestRecoveryInstallDoesNotAdoptUncommittedNew(t *testing.T) {
	for _, k := range realProviders() {
		for _, bOp := range []rotateOp{opDEK, opMaster} {
			for _, dOp := range []rotateOp{opDEK, opMaster} {
				t.Run(k.name+"/B-"+bOp.name+"/D-"+dOp.name, func(t *testing.T) {
					dir := t.TempDir()
					v0 := mustOpenReal(t, dir, k)
					set(t, v0, "ns", "s1", "value-1")
					_ = v0.Close()
					b := mustOpenReal(t, dir, k)
					b.testBeforeSwap = func() error { return errors.New("B killed before its rename") }
					if err := bOp.run(b); !errors.Is(err, ErrInconsistent) {
						t.Fatal(err)
					}
					_ = b.Close()

					var once sync.Once
					cPaused, cGo := make(chan struct{}), make(chan struct{})
					testRecoverBeforeInstall = func() {
						first := false
						once.Do(func() { first = true })
						if first { // only C's open waits
							close(cPaused)
							<-cGo
						}
					}
					defer func() { testRecoverBeforeInstall = nil }()
					type res struct {
						v   *Vault
						err error
					}
					cDone := make(chan res, 1)
					go func() { v, err := openReal(t, dir, k); cDone <- res{v, err} }()
					select {
					case <-cPaused:
					case <-time.After(20 * time.Second):
						t.Fatal("C's open never reached its install")
					}
					d := mustOpenReal(t, dir, k) // completes the same rotation
					var rel sync.Once
					release := func() { rel.Do(func() { close(cGo) }) }
					killed := errors.New("D killed before its commit")
					switch dOp.name {
					case "dek":
						d.testRewriteRow = func(n int) error {
							if n == 0 {
								release()
								return killed
							}
							return nil
						}
					case "master":
						d.testMasterPreCommit = func() error { release(); return killed }
					}
					dErr := dOp.run(d)
					release()
					r := <-cDone
					t.Logf("D: %v; C's open: %v", dErr, r.err)
					if r.v != nil {
						_ = r.v.Close()
					}
					_ = d.Close()
					checkNoLoss(t, dir, k, map[string]string{"s1": "value-1"})
				})
			}
		}
	}
}

// installPending refuses to rename a .new that is not at the epoch it was asked
// to install, and a database that is no longer at that epoch.
func TestInstallPendingChecksEpochs(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	v := mustOpenReal(t, dir, k)
	defer func() { _ = v.Close() }()
	set(t, v, "ns", "s", "x")
	master, err := v.provider.GetMasterSecret()
	if err != nil {
		t.Fatal(err)
	}
	// A .new at epoch + 5 (a rotation that is not this one) is never renamed.
	junk := v.km
	newPath := v.keychainPath + ".new"
	if err := junk.RewrapNew(newPath, master, v.vaultID, v.keyEpoch+5, testParams); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(v.keychainPath)
	km, dek, err := v.installPending(master, v.keyEpoch)
	if err != nil {
		t.Fatal(err)
	}
	_ = km.Close()
	if len(dek) == 0 {
		t.Fatal("no DEK")
	}
	if after, _ := os.ReadFile(v.keychainPath); string(after) != string(before) {
		t.Fatal("installPending renamed a .new of another epoch over keychain.json")
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatal("installPending removed a .new it did not install")
	}
	// The database at another epoch: refused.
	if _, _, err := v.installPending(master, v.keyEpoch+1); err == nil || !strings.Contains(err.Error(), "another rotation committed") {
		t.Fatalf("installPending at a wrong epoch: %v", err)
	}
}

// MED-2: the window between the provider's switch to a new master and the
// write of the new keychain, as a provider that cannot split the switch leaves
// it (here: the switch alone). A same-epoch handle's RotateDEK (the serve
// handle's automatic rotation) must refuse instead of re-keying the vault under
// the NEW master, and the operator's documented step must not lose the vault.
func TestRotateDEKRefusedInTheSwitchWindow(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			a := mustOpenReal(t, dir, k) // serve: long-lived, same epoch
			set(t, a, "ns", "s1", "value-1")

			b := mustOpenReal(t, dir, k)
			unlock, err := b.provider.(RotationLocker).LockForRotation()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.provider.(Rotator).RotateMasterSecret(); err != nil { // switched, nothing wrapped
				t.Fatal(err)
			}
			unlock() // kill -9 here: the lock dies with the process
			_ = b.Close()

			kc0, _ := os.ReadFile(a.KeychainPath())
			err = a.RotateDEK(context.Background())
			if err == nil || !strings.Contains(err.Error(), "does not open with the current master secret") {
				t.Fatalf("RotateDEK in the window: want the refusal, got %v", err)
			}
			if kc, _ := os.ReadFile(a.KeychainPath()); string(kc) != string(kc0) {
				t.Fatal("RotateDEK changed keychain.json in the window")
			}
			if _, err := os.Stat(a.KeychainPath() + ".new"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("RotateDEK left a .new in the window")
			}
			if err := a.RotateMaster(context.Background()); err == nil {
				t.Fatal("RotateMaster in the window must refuse too")
			}
			_ = a.Close()

			// Open says that the previous master opens it and changes nothing.
			if _, err := openReal(t, dir, k); err == nil || !strings.Contains(err.Error(), "PREVIOUS master secret") {
				t.Fatalf("open in the window: %v", err)
			}
			if k.name == "file" {
				// The file hint: keep the current key, then put .prev back.
				key := filepath.Join(dir, "master.key")
				cur, _ := os.ReadFile(key)
				if err := os.WriteFile(key+".current", cur, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(key+".prev", key); err != nil {
					t.Fatal(err)
				}
				checkNoLoss(t, dir, k, map[string]string{"s1": "value-1"})
				if got, _ := os.ReadFile(key + ".current"); string(got) != string(cur) {
					t.Fatal("the kept current key changed")
				}
			}
		})
	}
}

// MED-3: a handle that is stale after a rotation elsewhere must not write
// under its retired DEK (the row would be unreadable and would abort every
// later RotateDEK). The write is refused inside the write transaction and the
// handle stops.
func TestStaleHandleCannotWriteUnderRetiredDEK(t *testing.T) {
	for _, first := range []string{"dek", "master"} {
		for _, refuseFirst := range []bool{false, true} {
			name := first
			if refuseFirst {
				name += "/after-a-refused-rotation"
			}
			t.Run(name, func(t *testing.T) {
				k := realProviders()[0]
				dir := t.TempDir()
				a := mustOpenReal(t, dir, k)
				set(t, a, "ns", "s1", "value-1")
				b := mustOpenReal(t, dir, k)
				op := opDEK
				if first == "master" {
					op = opMaster
				}
				if err := op.run(b); err != nil {
					t.Fatal(err)
				}
				_ = b.Close()
				if refuseFirst {
					if err := a.RotateMaster(context.Background()); !errors.Is(err, ErrStaleHandle) {
						t.Fatalf("refused rotation: %v", err)
					}
				}
				err := a.SetSecret(context.Background(), SetSecretRequest{Name: "s2", Namespace: "ns", Agent: SystemAgent, Value: []byte("value-2")})
				if !errors.Is(err, ErrStaleHandle) || !errors.Is(err, ErrInconsistent) {
					t.Fatalf("a stale handle stored a secret: %v", err)
				}
				// The handle is stopped: nothing else works on it either.
				if _, err := get(t, a, "ns", "s1", 0); !errors.Is(err, ErrInconsistent) {
					t.Fatalf("a stale handle still serves: %v", err)
				}
				_ = a.Close()
				v := mustOpenReal(t, dir, k)
				defer func() { _ = v.Close() }()
				if got, err := get(t, v, "ns", "s1", 0); err != nil || got != "value-1" {
					t.Fatalf("s1: %q %v", got, err)
				}
				if _, err := get(t, v, "ns", "s2", 0); !errors.Is(err, ErrNotFound) {
					t.Fatalf("the refused secret exists: %v", err)
				}
				set(t, v, "ns", "s2", "value-2")
				if err := v.RotateDEK(context.Background()); err != nil {
					t.Fatalf("later RotateDEK: %v", err)
				}
				if got, err := get(t, v, "ns", "s2", 0); err != nil || got != "value-2" {
					t.Fatalf("s2: %q %v", got, err)
				}
			})
		}
	}
}

// A stale refusal of a rotation stops the handle too (its DEK may be retired).
func TestStaleRotationRefusalStopsTheHandle(t *testing.T) {
	for _, op := range []rotateOp{opMaster, opDEK} {
		t.Run(op.name, func(t *testing.T) {
			k := realProviders()[0]
			dir := t.TempDir()
			a := mustOpenReal(t, dir, k)
			defer func() { _ = a.Close() }()
			b := mustOpenReal(t, dir, k)
			if err := b.RotateDEK(context.Background()); err != nil {
				t.Fatal(err)
			}
			_ = b.Close()
			if err := op.run(a); !errors.Is(err, ErrStaleHandle) {
				t.Fatal(err)
			}
			if _, err := get(t, a, "ns", "absent", 0); !errors.Is(err, ErrInconsistent) {
				t.Fatalf("a refused stale handle still serves: %v", err)
			}
		})
	}
}

// The error text names the file, not its directory.
func TestRotationErrorsDoNotCarryThePath(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	a := mustOpenReal(t, dir, k)
	defer func() { _ = a.Close() }()
	b := mustOpenReal(t, dir, k)
	b.testBeforeSwap = func() error { return errors.New("kill") }
	_ = b.RotateDEK(context.Background())
	_ = b.Close()
	err := a.RotateMaster(context.Background())
	if err == nil || strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "keychain.json.new") {
		t.Fatalf("got %v", err)
	}
}

// A RotateDEK must read the master secret with the database write lock held.
// Here another handle's RotateMaster switches the provider and is killed before
// its commit (its .new, under the new master, is the only wrap of the vault
// under it) between this handle's start and its transaction: a master read
// earlier would be the old one, would pass the keychain check, and the leftover
// .new would be discarded and the vault re-keyed under the old master, leaving
// a vault that does not open with the current key (found by the kill torture
// under load).
func TestRotateDEKReadsTheMasterUnderTheLock(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			z := mustOpenReal(t, dir, k) // the long-lived handle, same epoch as x
			set(t, z, "ns", "s1", "value-1")
			x := mustOpenReal(t, dir, k)
			z.testBeforeDEKTx = func() {
				x.testMasterPreCommit = func() error { return errors.New("X killed before its commit") }
				_ = x.RotateMaster(context.Background()) // switched, .new written, uncommitted
				_ = x.Close()
			}
			newPath := z.KeychainPath() + ".new"
			err := z.RotateDEK(context.Background())
			if err == nil || !errors.Is(err, ErrRotationPending) {
				t.Fatalf("RotateDEK over a half-done master rotation: want ErrRotationPending, got %v", err)
			}
			if _, serr := os.Stat(newPath); serr != nil {
				t.Fatalf("the other rotation's .new was discarded: %v", serr)
			}
			_ = z.Close()
			checkNoLoss(t, dir, k, map[string]string{"s1": "value-1"})
		})
	}
}

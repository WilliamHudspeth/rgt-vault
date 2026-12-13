package vault

// RGT-562 review follow-ups: late installers, the admitted window, stale
// writers. Every case here failed before the fix that goes with it.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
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
	// A .new at the right epoch that does not unwrap under this master (another
	// key or vault) is not renamed either.
	if err := os.Remove(newPath); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{9}, 32)
	if err := junk.RewrapNew(newPath, other, v.vaultID, v.keyEpoch, testParams); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.installPending(master, v.keyEpoch); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(v.keychainPath); string(after) != string(before) {
		t.Fatal("installPending renamed a .new that does not unwrap under the master")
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

// MED-3: a handle that is stale after a rotation elsewhere (two `serve`
// processes on one vault, `rotate --target dek` on the other) reloads its keys
// by itself: reads work again (not "ciphertext is invalid or tampered with"),
// and a write is encrypted under the NEW DEK, never stored under the retired
// one.
func TestStaleHandleReloadsItsKeys(t *testing.T) {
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
				epoch := a.KeyEpoch()
				if refuseFirst {
					if err := a.RotateMaster(context.Background()); !errors.Is(err, ErrStaleHandle) {
						t.Fatalf("refused rotation: %v", err)
					}
				}
				if err := a.SetSecret(context.Background(), SetSecretRequest{Name: "s2", Namespace: "ns", Agent: SystemAgent, Value: []byte("value-2")}); err != nil {
					t.Fatalf("a stale handle must reload and store the secret: %v", err)
				}
				if a.KeyEpoch() == epoch {
					t.Fatal("the handle did not reload its key epoch")
				}
				for n, want := range map[string]string{"s1": "value-1", "s2": "value-2"} {
					if got, err := get(t, a, "ns", n, 0); err != nil || got != want {
						t.Fatalf("%s on the reloaded handle: %q %v", n, got, err)
					}
				}
				_ = a.Close()
				v := mustOpenReal(t, dir, k)
				defer func() { _ = v.Close() }()
				for n, want := range map[string]string{"s1": "value-1", "s2": "value-2"} {
					if got, err := get(t, v, "ns", n, 0); err != nil || got != want {
						t.Fatalf("after re-open %s: %q %v", n, got, err)
					}
				}
				if err := v.RotateDEK(context.Background()); err != nil {
					t.Fatalf("later RotateDEK: %v", err)
				}
			})
		}
	}
}

// A read on a handle whose DEK was retired reloads and answers; it is not
// reported as a tampered ciphertext.
func TestStaleHandleReadReloads(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	a := mustOpenReal(t, dir, k)
	defer func() { _ = a.Close() }()
	set(t, a, "ns", "s1", "value-1")
	b := mustOpenReal(t, dir, k)
	if err := b.RotateDEK(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if got, err := get(t, a, "ns", "s1", 0); err != nil || got != "value-1" {
		t.Fatalf("read on a stale handle: %q %v", got, err)
	}
	// A real tamper (the epoch did not move) is still a decryption failure.
	if _, err := a.aux.Exec("UPDATE secrets SET ciphertext = zeroblob(40) WHERE name = 's1'"); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, a, "ns", "s1", 0); err == nil || errors.Is(err, ErrStaleHandle) {
		t.Fatalf("a tampered ciphertext must stay a decryption failure: %v", err)
	}
}

// A refused stale rotation marks the handle; its next call reloads the keys.
func TestStaleRotationRefusalThenReload(t *testing.T) {
	for _, op := range []rotateOp{opMaster, opDEK} {
		t.Run(op.name, func(t *testing.T) {
			k := realProviders()[0]
			dir := t.TempDir()
			a := mustOpenReal(t, dir, k)
			defer func() { _ = a.Close() }()
			set(t, a, "ns", "s1", "value-1")
			b := mustOpenReal(t, dir, k)
			if err := b.RotateDEK(context.Background()); err != nil {
				t.Fatal(err)
			}
			_ = b.Close()
			if err := op.run(a); !errors.Is(err, ErrStaleHandle) {
				t.Fatal(err)
			}
			if got, err := get(t, a, "ns", "s1", 0); err != nil || got != "value-1" {
				t.Fatalf("the next call must reload: %q %v", got, err)
			}
			if err := op.run(a); err != nil { // and a rotation now goes through
				t.Fatalf("rotation after the reload: %v", err)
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

// A RotateMaster that fails between staging its .new and asking the provider
// to switch removes the .new WHILE it still holds the database write lock.
// Removed after the lock was released, the remove could delete the .new of a
// RotateDEK that took the lock in between: the DB at the new epoch, every row
// under the new DEK, no wrap of that DEK anywhere (RGT-562 review).
func TestFailedStagingRemovesItsNewUnderTheLock(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			v0 := mustOpenReal(t, dir, k)
			set(t, v0, "ns", "s1", "value-1")
			set(t, v0, "ns", "s2", "value-2")
			_ = v0.Close()
			a := mustOpenReal(t, dir, k)
			b := mustOpenReal(t, dir, k)
			a.testAfterNewWritten = func() error { return errors.New("injected failure before the switch") }
			bStaged := make(chan struct{})
			bDone := make(chan error, 1)
			var once sync.Once
			hooked := false
			a.testBeforeOwnNewRemove = func() {
				hooked = true
				// A is descheduled here (a GC pause, SIGSTOP, load): B tries to
				// run a DEK rotation. It must not get the lock until A's
				// transaction is over, i.e. until A's .new is gone.
				once.Do(func() {
					b.testRewriteRow = func(n int) error {
						if n == 0 {
							close(bStaged)
							// B is slow too: a late remove by A would land
							// while B's .new is its only wrap.
							time.Sleep(2 * time.Second)
						}
						return nil
					}
					go func() { bDone <- b.RotateDEK(context.Background()) }()
					select {
					case <-bStaged:
						t.Error("B staged its .new while A still held the write lock")
					case <-time.After(700 * time.Millisecond):
					}
				})
			}
			if err := a.RotateMaster(context.Background()); err == nil {
				t.Fatal("RotateMaster must fail")
			}
			if !hooked {
				t.Fatal("A never removed its own .new")
			}
			if bErr := <-bDone; bErr != nil {
				t.Fatalf("B's RotateDEK: %v", bErr)
			}
			_ = a.Close()
			_ = b.Close()
			checkNoLoss(t, dir, k, map[string]string{"s1": "value-1", "s2": "value-2"})
		})
	}
}

// The provider refusing the switch (a .prev / :prev of an earlier, unconfirmed
// rotation exists) leaves the staged .new in place (the provider may have
// applied part of it): harmless, the next rotation discards it, and it is never
// deleted behind another rotation's back.
func TestRefusedSwitchLeavesAHarmlessNew(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			a := mustOpenReal(t, dir, k)
			set(t, a, "ns", "s1", "value-1")
			switch k.name {
			case "file":
				key := filepath.Join(dir, "master.key")
				kb, _ := os.ReadFile(key)
				_ = os.WriteFile(key+".prev", kb, 0o600)
				_ = os.WriteFile(key+".prev.vault-id", []byte(a.VaultID()+"\n"), 0o600)
			case "keyring":
				be := dirKeyring(filepath.Join(dir, "fake-keyring"))
				if err := be.OwnSet("rgt_vault_test", "master_key:"+strings.ToLower(a.VaultID())+":prev", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.RotateMaster(context.Background()); err == nil {
				t.Fatal("RotateMaster must be refused by the provider")
			}
			// A DEK rotation (by anyone) goes through and replaces the leftover.
			if err := a.RotateDEK(context.Background()); err != nil {
				t.Fatalf("RotateDEK after the refusal: %v", err)
			}
			_ = a.Close()
			checkNoLoss(t, dir, k, map[string]string{"s1": "value-1"})
		})
	}
}

// Once the provider was asked to switch, RotateMaster never removes its .new,
// even when the provider reports an error (a backend that applied the write
// and failed to undo it may hold the new master: the .new is then the only wrap
// under it).
func TestRotateMasterKeepsNewAfterAFailedCommit(t *testing.T) {
	dir := t.TempDir()
	k := realProviders()[1] // keyring
	a := mustOpenReal(t, dir, k)
	defer func() { _ = a.Close() }()
	set(t, a, "ns", "s", "x")
	prov := a.provider.(*providers.KeyringProvider)
	be := dirKeyring(filepath.Join(dir, "fake-keyring"))
	acct := providers.OwnAccount("master_key", a.VaultID())
	own := be.OwnSet
	be.OwnSet = func(service, account, value string) error { // the write lands, then the backend fails (also the undo)
		err := own(service, account, value)
		if account == acct {
			return errors.New("backend failed after applying the write")
		}
		return err
	}
	prov.Backend = be
	if err := a.RotateMaster(context.Background()); err == nil {
		t.Fatal("must fail")
	}
	if _, err := os.Stat(a.KeychainPath() + ".new"); err != nil {
		t.Fatalf("the .new (the only wrap under the new master) was removed: %v", err)
	}
	_ = a.Close()
	checkNoLoss(t, dir, realProviders()[1], map[string]string{"s": "x"}) // Open completes it from .new
}

// installPending keeps trying for the database write lock while another
// rotation's transaction holds it (beyond the 5 s busy timeout of one attempt):
// a rotation that already committed must not give up and break its handle.
func TestInstallPendingWaitsForTheWriteLock(t *testing.T) {
	if testing.Short() {
		t.Skip("holds the database write lock for 6 s")
	}
	k := realProviders()[0]
	dir := t.TempDir()
	v := mustOpenReal(t, dir, k)
	defer func() { _ = v.Close() }()
	set(t, v, "ns", "s", "x")
	master, _ := v.provider.GetMasterSecret()
	holder, err := openAux(v.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	tx, err := holder.BeginTx(context.Background(), nil) // BEGIN IMMEDIATE
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(6 * time.Second); _ = tx.Rollback() }()
	km, dek, err := v.installPending(master, v.keyEpoch)
	if err != nil {
		t.Fatalf("installPending gave up on a lock that was released after 6 s: %v", err)
	}
	_ = km.Close()
	if len(dek) == 0 {
		t.Fatal("no DEK")
	}
}

// A recovery that meets a rotation still holding the write lock says so.
func TestRecoveryBusyIsRotationInProgress(t *testing.T) {
	old := recoverLockWait
	recoverLockWait = 300 * time.Millisecond
	defer func() { recoverLockWait = old }()
	defer SetRecoverBudgets(300*time.Millisecond, 300*time.Millisecond)()
	k := realProviders()[0]
	dir := t.TempDir()
	v0 := mustOpenReal(t, dir, k)
	set(t, v0, "ns", "s", "x")
	_ = v0.Close()
	b := mustOpenReal(t, dir, k)
	b.testBeforeSwap = func() error { return errors.New("B killed before its rename") }
	if err := b.RotateMaster(context.Background()); !errors.Is(err, ErrInconsistent) {
		t.Fatal(err)
	}
	_ = b.Close()
	// A rotation elsewhere holds the write lock.
	holder, err := openAux(filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	tx, err := holder.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// B committed epoch 2, so Open does not need the lock to bump it; hold it
	// while the next recovery (a master rotation killed before its commit)
	// needs to.
	_ = tx.Rollback()
	c := mustOpenReal(t, dir, k) // completes B's rotation
	c.testMasterPreCommit = func() error { return errors.New("C killed before its commit") }
	_ = c.RotateMaster(context.Background())
	_ = c.Close()
	tx, err = holder.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	_, err = openReal(t, dir, k)
	if !errors.Is(err, ErrRotationInProgress) || !strings.Contains(err.Error(), "another process is rotating keys") {
		t.Fatalf("open while a rotation holds the write lock: %v", err)
	}
}

// Open waits (with a backoff) for a rotation that is still running in another
// process, instead of failing after one short wait: a rotation holds the write
// lock for well under a second.
func TestOpenWaitsForARotationInFlight(t *testing.T) {
	old := recoverLockWait
	recoverLockWait = 200 * time.Millisecond
	defer func() { recoverLockWait = old }()
	k := realProviders()[0]
	dir := t.TempDir()
	v0 := mustOpenReal(t, dir, k)
	set(t, v0, "ns", "s", "x")
	_ = v0.Close()
	b := mustOpenReal(t, dir, k)
	b.testMasterPreCommit = func() error { return errors.New("B killed before its commit") }
	_ = b.RotateMaster(context.Background()) // provider switched, .new staged, epoch not committed
	_ = b.Close()
	holder, err := openAux(filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	tx, err := holder.BeginTx(context.Background(), nil) // a rotation "in flight"
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(1200 * time.Millisecond); _ = tx.Rollback() }()
	start := time.Now()
	v, err := openReal(t, dir, k)
	if err != nil {
		t.Fatalf("Open must wait for the rotation in flight: %v", err)
	}
	defer func() { _ = v.Close() }()
	if time.Since(start) < time.Second {
		t.Fatalf("Open did not wait for the lock (%v)", time.Since(start))
	}
	if got, err := get(t, v, "ns", "s", 0); err != nil || got != "x" {
		t.Fatalf("%q %v", got, err)
	}
}

// A committed rotation whose .new another process already installed, and which
// then rotated again, is not a failure: the handle is only stale.
func TestInstallAfterAnotherProcessRotatedAgain(t *testing.T) {
	for _, op := range []rotateOp{opDEK, opMaster} {
		t.Run(op.name, func(t *testing.T) {
			k := realProviders()[0]
			dir := t.TempDir()
			a := mustOpenReal(t, dir, k)
			defer func() { _ = a.Close() }()
			set(t, a, "ns", "s", "value")
			paused, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			a.testBeforeSwap = func() error { close(paused); <-resume; return nil }
			go func() { done <- op.run(a) }()
			<-paused                                                  // A committed and is paused before its rename
			c := mustOpenReal(t, dir, k)                              // completes A's rotation
			if err := c.RotateDEK(context.Background()); err != nil { // and rotates again
				t.Fatal(err)
			}
			_ = c.Close()
			close(resume)
			if err := <-done; err != nil {
				t.Fatalf("A's rotation had committed and was completed by another process: %v", err)
			}
			if got, err := get(t, a, "ns", "s", 0); err != nil || got != "value" {
				t.Fatalf("A is broken after a rotation that went fine: %q %v", got, err)
			}
		})
	}
}

// reloadKeys re-reads while the key epoch keeps moving under it (a rotation
// that commits between its read of the epoch and its read of keychain.json).
func TestReloadKeysRetriesWhileTheEpochMoves(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	a := mustOpenReal(t, dir, k)
	defer func() { _ = a.Close() }()
	set(t, a, "ns", "s", "value")
	b := mustOpenReal(t, dir, k)
	if err := b.RotateDEK(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A reads epoch 2; before it loads keychain.json B rotates again (epoch 3).
	once := false
	a.testBetweenEpochAndLoad = func() {
		if !once {
			once = true
			if err := b.RotateDEK(context.Background()); err != nil {
				t.Error(err)
			}
		}
	}
	a.stale.Store(true)
	if got, err := get(t, a, "ns", "s", 0); err != nil || got != "value" {
		t.Fatalf("a reload racing a rotation must succeed: %q %v", got, err)
	}
	_ = b.Close()
	if a.KeyEpoch() != 3 {
		t.Fatalf("epoch %d, want 3", a.KeyEpoch())
	}
}

// pendingUnwraps: a .new at the right epoch that belongs to another vault, or
// is not a keychain, is never installed.
func TestPendingUnwrapsRejectsForeignAndGarbage(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	v := mustOpenReal(t, dir, k)
	defer func() { _ = v.Close() }()
	master, _ := v.provider.GetMasterSecret()
	newPath := v.keychainPath + ".new"
	if !func() bool {
		if err := v.km.RewrapNew(newPath, master, v.vaultID, v.keyEpoch, testParams); err != nil {
			t.Fatal(err)
		}
		return v.pendingUnwraps(newPath, master, v.keyEpoch)
	}() {
		t.Fatal("a .new of this vault, master and epoch must unwrap")
	}
	_ = os.Remove(newPath)
	if err := v.km.RewrapNew(newPath, master, "another-vault-id", v.keyEpoch, testParams); err != nil {
		t.Fatal(err)
	}
	if v.pendingUnwraps(newPath, master, v.keyEpoch) {
		t.Fatal("a .new wrapped for another vault id must not unwrap")
	}
	_ = os.Remove(newPath)
	if err := os.WriteFile(newPath, []byte(`{"key_epoch": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v.pendingUnwraps(newPath, master, v.keyEpoch) {
		t.Fatal("a file that only claims the epoch must not unwrap")
	}
	if v.pendingUnwraps(newPath+".missing", master, v.keyEpoch) {
		t.Fatal("a missing file must not unwrap")
	}
}

// installPending retries only on a busy lock: any other error returns at once.
func TestInstallPendingDoesNotSpinOnOtherErrors(t *testing.T) {
	k := realProviders()[0]
	dir := t.TempDir()
	v := mustOpenReal(t, dir, k)
	defer func() { _ = v.Close() }() // closes the store too: Windows cannot remove an open vault.db
	master, _ := v.provider.GetMasterSecret()
	_ = v.aux.Close() // BeginTx now fails with "database is closed", not busy
	start := time.Now()
	if _, _, err := v.installPendingWait(master, v.keyEpoch, 20*time.Second); err == nil {
		t.Fatal("must fail")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("installPending kept retrying a non-busy error for %v", time.Since(start))
	}
	if isBusy(errors.New("database is closed")) || !isBusy(errors.New("database is locked (5) (SQLITE_BUSY)")) {
		t.Fatal("isBusy")
	}
}

// An Open that waited behind a rotation in flight re-reads the master secret
// (and the epoch) on every attempt: that rotation, and another one after it,
// may have switched the provider while it waited (RGT-562 review).
func TestOpenRereadsTheMasterAfterWaitingForARotation(t *testing.T) {
	old := recoverLockWait
	recoverLockWait = 200 * time.Millisecond
	defer func() { recoverLockWait = old }()
	defer SetRecoverBudgets(20*time.Second, 3*time.Second)()
	for _, k := range append(realProviders(), dpapiKind(nil)) {
		for _, killC := range []bool{false, true} {
			name := k.name
			if killC {
				name += "/C-killed-at-the-switch"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				v0 := mustOpenReal(t, dir, k)
				set(t, v0, "ns", "s", "value")
				_ = v0.Close()

				// C is mid-rotation: the provider has switched to C's master, C's
				// .new is staged, and C holds the database write lock.
				c := mustOpenReal(t, dir, k)
				cPaused, cGo, cDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
				c.testMasterPreCommit = func() error {
					close(cPaused)
					<-cGo
					if killC {
						return errors.New("C killed after the switch, before its commit")
					}
					return nil
				}
				go func() { cDone <- c.RotateMaster(context.Background()) }()
				<-cPaused

				var once sync.Once
				testAfterRecoverWait = func() {
					once.Do(func() {
						// While the opener waits: C finishes, and D rotates the
						// master again. The provider now holds D's master.
						close(cGo)
						err := <-cDone
						_ = c.Close()
						if killC { // C died: its lock is released, its .new and the switched master stay
							if err == nil {
								t.Error("C should have been killed")
							}
							return
						}
						if err != nil {
							t.Errorf("C: %v", err)
						}
						d := mustOpenReal(t, dir, k)
						if err := d.RotateMaster(context.Background()); err != nil {
							t.Errorf("D: %v", err)
						}
						_ = d.Close()
					})
				}
				defer func() { testAfterRecoverWait = nil }()
				v, err := openReal(t, dir, k) // A: reads C's master, then waits
				if err != nil {
					t.Fatalf("an open that waited behind a rotation must use the master of the moment: %v", err)
				}
				defer func() { _ = v.Close() }()
				if got, err := get(t, v, "ns", "s", 0); err != nil || got != "value" {
					t.Fatalf("%q %v", got, err)
				}
				want := int64(3) // C and D rotated
				if killC {
					want = 2 // C's rotation, completed by the open
				}
				if v.KeyEpoch() != want {
					t.Fatalf("epoch %d, want %d", v.KeyEpoch(), want)
				}
			})
		}
	}
}

// Open's recovery meets a .new that another process already installed, and that
// process rotated again: the epoch is past the .new being installed. The
// recovery must not fail the open; it starts again from the database's epoch.
func TestRecoveryAfterAnotherProcessInstalledAndRotatedAgain(t *testing.T) {
	for _, k := range realProviders() {
		for _, dOp := range []rotateOp{opDEK, opMaster} {
			t.Run(k.name+"/D-"+dOp.name, func(t *testing.T) {
				dir := t.TempDir()
				v0 := mustOpenReal(t, dir, k)
				set(t, v0, "ns", "s", "value")
				_ = v0.Close()
				b := mustOpenReal(t, dir, k)
				b.testBeforeSwap = func() error { return errors.New("B killed before its rename") }
				if err := b.RotateDEK(context.Background()); !errors.Is(err, ErrInconsistent) {
					t.Fatal(err)
				}
				_ = b.Close()

				var once sync.Once
				cPaused, cGo := make(chan struct{}), make(chan struct{})
				testRecoverBeforeInstall = func() {
					first := false
					once.Do(func() { first = true })
					if first { // only A's open waits
						close(cPaused)
						<-cGo
					}
				}
				defer func() { testRecoverBeforeInstall = nil }()
				type res struct {
					v   *Vault
					err error
				}
				aDone := make(chan res, 1)
				go func() { v, err := openReal(t, dir, k); aDone <- res{v, err} }()
				select {
				case <-cPaused:
				case <-time.After(20 * time.Second):
					t.Fatal("A's open never reached its install")
				}
				d := mustOpenReal(t, dir, k)       // installs B's .new
				if err := dOp.run(d); err != nil { // and rotates again: the epoch is past B's
					t.Fatalf("D: %v", err)
				}
				_ = d.Close()
				close(cGo)
				r := <-aDone
				if r.err != nil {
					t.Fatalf("A's recovery must not fail because the rotation it completes was completed and superseded: %v", r.err)
				}
				defer func() { _ = r.v.Close() }()
				if got, err := get(t, r.v, "ns", "s", 0); err != nil || got != "value" {
					t.Fatalf("%q %v", got, err)
				}
				if r.v.KeyEpoch() != 3 {
					t.Fatalf("epoch %d, want 3", r.v.KeyEpoch())
				}
			})
		}
	}
}

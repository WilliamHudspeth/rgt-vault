package providers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RGT-552 follow-ups of the PR #75 review.

// providerIn is a provider bound to testVaultID whose keychain.json is in a NEW directory (one per call),
// with the registry (and so the per-vault locks) in registry; "-" disables it.
func providerIn(t *testing.T, registry string) (*KeyringProvider, string, *[]string) {
	t.Helper()
	dir := secureDir(t)
	var w []string
	p := NewKeyringProvider("", "")
	p.RegistryPath = registry
	p.Warn = func(s string) { w = append(w, s) }
	p.BindVaultPath(filepath.Join(dir, "keychain.json"))
	if err := p.BindVault(testVaultID); err != nil {
		t.Fatal(err)
	}
	return p, dir, &w
}

func registryIn(t *testing.T) string {
	return filepath.Join(secureDir(t), "config", KeyringRegistryFile)
}

// Item 2: RotateMasterSecret refuses to run without the vault's keyring lock, in both modes (defence in
// depth: vault.RotateMaster takes it through LockForRotation first).
func TestKeyringRotateRequiresTheLock(t *testing.T) {
	for _, mode := range []string{"own", "shared"} {
		t.Run(mode, func(t *testing.T) {
			f := useFakeKeyring(t)
			if mode == "own" {
				f.own[ownKey()] = enc(seq32())
			} else {
				f.store[sharedKey()] = pyVector
			}
			p, _, _ := providerIn(t, "-")
			if p.Mode() != mode {
				t.Fatalf("mode %s", p.Mode())
			}
			before := f.own[ownKey()] + f.store[sharedKey()]
			if _, err := p.RotateMasterSecret(); err == nil || !strings.Contains(err.Error(), "needs its keyring lock") {
				t.Fatalf("rotation without the lock: %v", err)
			}
			if f.own[ownKey()]+f.store[sharedKey()] != before || len(f.own[prevKey()]) != 0 || f.sets != 0 {
				t.Fatal("a refused rotation changed a keyring entry")
			}
			lockT(t, p)
			if _, err := p.RotateMasterSecret(); err != nil {
				t.Fatalf("with the lock: %v", err)
			}
		})
	}
}

// Item 4: a copy of a vault directory (same vault id, same keyring entries) must share the lock of the
// original, so a rotation in one and an open, restore or migrate in the other still exclude each other.
func TestKeyringLockIsSharedByCopiesOfAVault(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	t.Cleanup(SetKeyringLockTimeouts(100*time.Millisecond, 50*time.Millisecond))
	reg := registryIn(t)
	orig, _, _ := providerIn(t, reg)
	cp, _, _ := providerIn(t, reg) // another directory, same vault id
	unlock, err := orig.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cp.LockVault(); !errors.Is(err, ErrKeyringBusy) {
		t.Fatalf("the copy took the original's lock: %v", err)
	}
	if _, err := cp.LockForRotation(); !errors.Is(err, ErrKeyringBusy) {
		t.Fatalf("the copy rotated under the original's lock: %v", err)
	}
	unlock()
	u2, err := cp.LockVault()
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	u2()
	// The lock is in the user config directory, not in the vault directory.
	if !strings.HasPrefix(cp.lockPath(), filepath.Dir(reg)) || filepath.Base(filepath.Dir(cp.lockPath())) != KeyringLocksDir {
		t.Fatalf("lock path %s is not under %s", cp.lockPath(), filepath.Dir(reg))
	}
	// A different vault id has its own lock.
	other := NewKeyringProvider("", "")
	other.RegistryPath = reg
	other.BindVaultPath(filepath.Join(secureDir(t), "keychain.json"))
	if err := other.BindVault("another-vault"); err != nil {
		t.Fatal(err)
	}
	u3, err := orig.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	defer u3()
	if u4, err := other.LockVault(); err != nil {
		t.Fatalf("vaults with different ids must not share a lock: %v", err)
	} else {
		u4()
	}
}

// With the registry disabled there is no per-user directory: the lock stays beside keychain.json.
func TestKeyringLockFallsBackBesideKeychainWithoutRegistry(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, _ := providerIn(t, "-")
	if got, want := p.lockPath(), filepath.Join(dir, KeyringLockFile); got != want {
		t.Fatalf("lock path %s, want %s", got, want)
	}
}

// Item 5: a marker that names another vault is reported and repaired; an empty one is repaired.
func TestKeyringMarkerNamingAnotherVaultIsRepaired(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, w := providerIn(t, "-")
	marker := filepath.Join(dir, KeyringOwnMarkerFile)
	if err := os.WriteFile(marker, []byte("some-other-vault\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(marker); strings.TrimSpace(string(b)) != testVaultID {
		t.Fatalf("marker still holds %q", b)
	}
	if len(*w) != 1 || !strings.Contains((*w)[0], "some-other-vault") || !strings.Contains((*w)[0], testVaultID) ||
		!strings.Contains((*w)[0], "copied") {
		t.Fatalf("warnings: %q", *w)
	}
}

func TestKeyringEmptyMarkerIsRepairedQuietly(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, w := providerIn(t, "-")
	marker := filepath.Join(dir, KeyringOwnMarkerFile)
	if err := os.WriteFile(marker, nil, 0o600); err != nil { // a crash after create, before write
		t.Fatal(err)
	}
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(marker); strings.TrimSpace(string(b)) != testVaultID || len(*w) != 0 {
		t.Fatalf("marker %q warnings %q", b, *w)
	}
	// A vault whose own entry vanishes now fails closed, as the marker is back.
	delete(f.own, ownKey())
	q := NewKeyringProvider("", "")
	q.RegistryPath, q.Warn = "-", func(string) {}
	q.BindVaultPath(filepath.Join(dir, "keychain.json"))
	if err := q.BindVault(testVaultID); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("own entry deleted after repair: %v", err)
	}
}

// A marker for another vault in the directory of a vault that has no own entry: the vault keeps the
// shared entry (the marker is not about it) but the operator is told.
func TestKeyringForeignMarkerWarnsAtBind(t *testing.T) {
	f := useFakeKeyring(t)
	f.store[sharedKey()] = pyVector
	dir := secureDir(t)
	if err := os.WriteFile(filepath.Join(dir, KeyringOwnMarkerFile), []byte("some-other-vault\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var w []string
	p := NewKeyringProvider("", "")
	p.RegistryPath, p.Warn = "-", func(s string) { w = append(w, s) }
	p.BindVaultPath(filepath.Join(dir, "keychain.json"))
	if err := p.BindVault(testVaultID); err != nil || p.Mode() != "shared" {
		t.Fatalf("%v %s", err, p.Mode())
	}
	if len(w) != 1 || !strings.Contains(w[0], "some-other-vault") {
		t.Fatalf("warnings: %q", w)
	}
}

// Item 6: an open that lands in the middle of another process's rotation is told to wait, not to run
// restore-previous; with no rotation running the hint is the restore-previous one.
func TestKeyringRecoveryHintSoftensWhileTheLockIsHeld(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	reg := registryIn(t)
	p, _, _ := providerIn(t, reg)
	if h := p.RecoveryHint(); !strings.HasPrefix(h, "the previous master secret is kept") || !strings.Contains(h, "restore-previous") {
		t.Fatalf("idle hint: %s", h)
	}
	other, _, _ := providerIn(t, reg) // a rotating process, here a second provider with its own lock handle
	unlock, err := other.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	h := p.RecoveryHint()
	unlock()
	if !strings.HasPrefix(h, "another rgt-vault process is changing this vault's master secret right now") ||
		!strings.Contains(h, "wait for it to finish") {
		t.Fatalf("hint while the lock is held: %s", h)
	}
	// The hint probe must not leave the lock taken.
	if u, err := other.LockVault(); err != nil {
		t.Fatalf("lock still held after RecoveryHint: %v", err)
	} else {
		u()
	}
}

// PreviousSecretKept reports the :prev entry (the CLI says whether a leftover remains).
func TestKeyringPreviousSecretKept(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, _, _ := providerIn(t, "-")
	if _, kept := p.PreviousSecretKept(); kept {
		t.Fatal("no :prev yet")
	}
	f.own[prevKey()] = enc(seq32())
	acct, kept := p.PreviousSecretKept()
	if !kept || acct != PrevAccount("master_key", testVaultID) {
		t.Fatalf("%q %v", acct, kept)
	}
	var unbound KeyringProvider
	if _, kept := unbound.PreviousSecretKept(); kept {
		t.Fatal("an unbound provider has no :prev")
	}
}

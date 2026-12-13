package providers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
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
	p.LockTimeout, p.ConfirmLockTimeout = 100*time.Millisecond, 50*time.Millisecond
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
	if lp := cp.perVaultLockPath(); !strings.HasPrefix(lp, filepath.Dir(reg)) || filepath.Base(filepath.Dir(lp)) != KeyringLocksDir {
		t.Fatalf("lock path %s is not under %s", lp, filepath.Dir(reg))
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
	if got, deg := p.lockFiles(); deg || len(got) != 1 || got[0] != filepath.Join(dir, KeyringLockFile) {
		t.Fatalf("lock files %v degraded %v", got, deg)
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

// B1: a build that locks only <vault dir>/keyring.lock (every build before the per-vault-id lock) must
// still exclude this one, in both directions: the legacy lock is taken first, then the per-vault-id lock.
func TestKeyringLockExcludesOlderBuildsAndTakesLocksInOrder(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	reg := registryIn(t)
	p, dir, w := providerIn(t, reg)
	legacy := filepath.Join(dir, KeyringLockFile)
	old, err := secfile.TryLock(legacy, time.Second) // an older build rotating this vault
	if err != nil {
		t.Fatal(err)
	}
	// An ordinary open must not remove :prev while the older build holds its lock.
	f.own[prevKey()] = enc(seq32())
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; !ok {
		t.Fatal("an open removed :prev while an older build held <vault dir>/keyring.lock")
	}
	if len(*w) == 0 || !strings.Contains((*w)[len(*w)-1], "keeping the previous master secret") {
		t.Fatalf("warnings %q", *w)
	}
	if _, err := p.LockVault(); !errors.Is(err, ErrKeyringBusy) {
		t.Fatalf("LockVault under an older build's lock: %v", err)
	}
	if h := p.RecoveryHint(); !strings.HasPrefix(h, "another rgt-vault process") {
		t.Fatalf("hint %q", h)
	}
	old()
	// The other direction: while this build holds the pair, an older build cannot take its one lock.
	unlock, err := p.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	if u, err := secfile.TryLock(legacy, 50*time.Millisecond); err == nil {
		u()
		t.Fatal("an older build took <vault dir>/keyring.lock while a rotation held the vault's lock")
	}
	unlock()
	// Order and cleanup: when the second lock is held elsewhere, the first one is not left taken.
	per, err := secfile.TryLock(p.perVaultLockPath(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.LockVault(); !errors.Is(err, ErrKeyringBusy) {
		t.Fatalf("per-vault lock held: %v", err)
	}
	if u, err := secfile.TryLock(legacy, time.Second); err != nil {
		t.Fatalf("a failed LockVault left the legacy lock taken: %v", err)
	} else {
		u()
	}
	per()
}

// B2: a config directory that fails the secret-file checks (group-writable) disables the per-vault-id
// lock; that is said once, and the legacy lock still works.
func TestKeyringLockDirRejectedWarnsOnce(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	cfg := secureDir(t)
	if err := os.Chmod(cfg, 0o775); err != nil {
		t.Fatal(err)
	}
	if secfile.EnsureDir(filepath.Join(cfg, KeyringLocksDir)) == nil {
		t.Skip("this platform accepts a group-writable directory")
	}
	p, dir, w := providerIn(t, filepath.Join(cfg, KeyringRegistryFile))
	for i := 0; i < 3; i++ {
		u, err := p.LockVault()
		if err != nil {
			t.Fatal(err)
		}
		u()
	}
	if len(*w) != 1 || !strings.Contains((*w)[0], "does not share the lock") || !strings.Contains((*w)[0], KeyringLocksDir) {
		t.Fatalf("warnings %q", *w)
	}
	if files, deg := p.lockFiles(); !deg || len(files) != 1 || files[0] != filepath.Join(dir, KeyringLockFile) {
		t.Fatalf("lock files %v degraded %v", files, deg)
	}
}

// B3: a group-writable vault directory does not stop the marker from being repaired, and the warning
// about a foreign marker is not repeated on every open.
func TestKeyringMarkerRepairedInGroupWritableVaultDir(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, w := providerIn(t, "-")
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, KeyringOwnMarkerFile)
	if err := os.WriteFile(marker, []byte("some-other-vault\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(marker); strings.TrimSpace(string(b)) != testVaultID {
		t.Fatalf("marker not repaired: %q (warnings %q)", b, *w)
	}
	if len(*w) != 1 {
		t.Fatalf("warnings %q", *w)
	}
	q := NewKeyringProvider("", "")
	q.RegistryPath = "-"
	var w2 []string
	q.Warn = func(s string) { w2 = append(w2, s) }
	q.BindVaultPath(filepath.Join(dir, "keychain.json"))
	if err := q.BindVault(testVaultID); err != nil {
		t.Fatal(err)
	}
	if err := q.ConfirmMasterSecret(testVaultID, seq32()); err != nil || len(w2) != 0 {
		t.Fatalf("the next open warned again: %v %q", err, w2)
	}
	if left, _ := filepath.Glob(marker + ".tmp-*"); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// B4: asking for the recovery hint (it probes the lock) creates no lock file and no directory.
func TestKeyringRecoveryHintProbeCreatesNothing(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	reg := registryIn(t)
	p, dir, _ := providerIn(t, reg)
	_ = p.RecoveryHint()
	if _, err := os.Lstat(filepath.Join(dir, KeyringLockFile)); err == nil {
		t.Fatal("the probe created keyring.lock beside keychain.json")
	}
	if _, err := os.Lstat(filepath.Dir(reg)); err == nil {
		t.Fatal("the probe created the config directory")
	}
}

// The order is fixed (legacy lock, then per-vault-id lock): a process waiting for the legacy lock must
// not already hold the per-vault-id one.
func TestKeyringLockWaitsForTheLegacyLockBeforeTakingTheSecond(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, _ := providerIn(t, registryIn(t))
	p.LockTimeout = 5 * time.Second
	old, err := secfile.TryLock(filepath.Join(dir, KeyringLockFile), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		unlock func()
		err    error
	}
	done := make(chan res, 1)
	go func() { u, err := p.LockVault(); done <- res{u, err} }()
	time.Sleep(150 * time.Millisecond) // LockVault is now waiting on the legacy lock
	probe, err := secfile.TryLock(p.perVaultLockPath(), 0)
	if err != nil {
		t.Fatalf("the per-vault-id lock is held while LockVault still waits for the legacy lock: %v", err)
	}
	probe()
	old()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	r.unlock()
}

// MED-1: when the per-vault-id lock cannot be used (the config directory fails the secret-file checks)
// a COPY of the vault in another directory is not excluded by the original's rotation, so an open must
// keep :prev (the only secret that is sure to open the vault if the rotator dies half way).
func TestKeyringConfirmKeepsPrevWhenThePerVaultLockIsUnusable(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	cfg := secureDir(t)
	if err := os.Chmod(cfg, 0o775); err != nil {
		t.Fatal(err)
	}
	if secfile.EnsureDir(filepath.Join(cfg, KeyringLocksDir)) == nil {
		t.Skip("this platform accepts a group-writable directory")
	}
	reg := filepath.Join(cfg, KeyringRegistryFile)
	orig, _, _ := providerIn(t, reg)
	cp, _, w := providerIn(t, reg) // same vault id, same registry directory, another vault directory
	rot, err := orig.LockVault()   // a rotation of the original is running
	if err != nil {
		t.Fatal(err)
	}
	defer rot()
	f.own[prevKey()] = enc(seq32())
	if err := cp.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; !ok {
		t.Fatalf(":prev was removed by an open of a copy during a rotation (warnings %q)", *w)
	}
	if !strings.Contains(strings.Join(*w, "\n"), "keeping the previous master secret") {
		t.Fatalf("no warning that :prev was kept: %q", *w)
	}
}

// With the registry disabled by the user ("-") there is no per-vault lock to wait for: :prev is removed
// under the legacy lock as before.
func TestKeyringConfirmRemovesPrevWithRegistryDisabled(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, _, w := providerIn(t, "-")
	f.own[prevKey()] = enc(seq32())
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; ok || len(*w) != 0 {
		t.Fatalf(":prev kept (%v) warnings %q", ok, *w)
	}
}

// LOW-1: with a usable config directory, an open of a COPY is excluded by a rotation of the original
// through the per-vault-id lock (the legacy locks of the two directories differ).
func TestKeyringConfirmInACopyIsExcludedByTheRotatorsLock(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	reg := registryIn(t)
	orig, _, _ := providerIn(t, reg)
	cp, _, w := providerIn(t, reg)
	rot, err := orig.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	defer rot()
	f.own[prevKey()] = enc(seq32())
	if err := cp.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; !ok {
		t.Fatalf(":prev removed during a rotation of the original (warnings %q)", *w)
	}
	rot()
	if err := cp.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.own[prevKey()]; ok {
		t.Fatal(":prev not removed once the rotation had finished")
	}
}

// LOW-2: the wait for the two locks shares ONE deadline: it is not restarted for the second lock.
// Checked on the timeout each lock is handed, not on wall-clock time (a loaded runner makes any
// upper bound on elapsed time flaky): once the first lock was waited for, the second gets
// what is left of the budget.
func TestKeyringLockTimeoutIsSharedByBothLocks(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, _ := providerIn(t, registryIn(t))
	const budget = time.Second
	p.LockTimeout = budget
	var mu sync.Mutex
	var given []time.Duration
	old := keyringTryLock
	keyringTryLock = func(path string, timeout time.Duration) (func(), error) {
		mu.Lock()
		given = append(given, timeout)
		mu.Unlock()
		return old(path, timeout)
	}
	defer func() { keyringTryLock = old }()
	busy := func() {
		t.Helper()
		start := time.Now()
		if _, err := p.LockVault(); !errors.Is(err, ErrKeyringBusy) {
			t.Fatalf("want busy: %v", err)
		}
		if d := time.Since(start); d < budget*8/10 { // it did wait (a lower bound cannot flake)
			t.Fatalf("gave up after %v, before the %v budget", d, budget)
		}
	}
	legacy, err := secfile.TryLock(filepath.Join(dir, KeyringLockFile), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	busy()
	legacy()
	per, err := secfile.TryLock(p.perVaultLockPath(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	busy()
	per()
	// The legacy lock is released after 400 ms while the per-vault lock stays held: the second lock
	// is handed what remains of the budget (at most 600 ms), not a fresh one.
	if legacy, err = secfile.TryLock(filepath.Join(dir, KeyringLockFile), time.Second); err != nil {
		t.Fatal(err)
	}
	if per, err = secfile.TryLock(p.perVaultLockPath(), time.Second); err != nil {
		t.Fatal(err)
	}
	defer per()
	mu.Lock()
	given = nil
	mu.Unlock()
	const delay = 400 * time.Millisecond
	go func() { time.Sleep(delay); legacy() }()
	busy()
	mu.Lock()
	defer mu.Unlock()
	if len(given) < 2 {
		t.Fatalf("expected both locks to be tried, got %v", given)
	}
	// Waiting for the first lock took at least delay, so the second lock's budget is at most
	// budget - delay, however slow the machine is.
	if second := given[len(given)-1]; second > budget-delay {
		t.Fatalf("the second lock was handed %v: the budget %v was restarted (the first lock was waited for %v)", second, budget, delay)
	}
}

// LOW-5: a dangling symlink at the marker path is replaced (and said so), not silently left.
func TestKeyringMarkerDanglingSymlinkIsReplaced(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	p, dir, w := providerIn(t, "-")
	marker := filepath.Join(dir, KeyringOwnMarkerFile)
	if err := os.Symlink(filepath.Join(dir, "nowhere"), marker); err != nil {
		t.Skipf("no symlinks: %v", err)
	}
	if err := p.ConfirmMasterSecret(testVaultID, seq32()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(marker)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("marker still a link: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(marker); strings.TrimSpace(string(b)) != testVaultID {
		t.Fatalf("marker holds %q", b)
	}
	if _, err := os.Lstat(filepath.Join(dir, "nowhere")); err == nil {
		t.Fatal("the link target was created")
	}
	if len(*w) != 1 || !strings.Contains((*w)[0], "symbolic link") {
		t.Fatalf("warnings %q", *w)
	}
}

// A KeyringBackend with a missing function is a programming error, not a silent fall back to the
// real OS keyring.
func TestKeyringPartialBackendPanics(t *testing.T) {
	p := NewKeyringProvider("", "")
	p.Backend = &KeyringBackend{Get: func(string, string) (string, error) { return "", ErrKeyringEntryNotFound }}
	if _, err := p.kGet("s", "u"); err == nil || !errors.Is(err, ErrKeyringEntryNotFound) {
		t.Fatalf("set function not used: %v", err)
	}
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "KeyringBackend.OwnGet is nil") {
			t.Fatalf("recover: %v", r)
		}
	}()
	_, _ = p.kOwnGet("s", "a")
}

// The CLI builds several providers for one command: the "lock directory cannot be used" warning is
// printed once per directory, not once per provider.
func TestKeyringLockDirWarningIsPrintedOncePerDirectory(t *testing.T) {
	f := useFakeKeyring(t)
	f.own[ownKey()] = enc(seq32())
	cfg := secureDir(t)
	if err := os.Chmod(cfg, 0o775); err != nil {
		t.Fatal(err)
	}
	if secfile.EnsureDir(filepath.Join(cfg, KeyringLocksDir)) == nil {
		t.Skip("this platform accepts a group-writable directory")
	}
	reg := filepath.Join(cfg, KeyringRegistryFile)
	a, _, wa := providerIn(t, reg)
	b, _, wb := providerIn(t, reg)
	for _, p := range []*KeyringProvider{a, b, a, b} {
		u, err := p.LockVault()
		if err != nil {
			t.Fatal(err)
		}
		u()
	}
	if n := len(*wa) + len(*wb); n != 1 {
		t.Fatalf("%d warnings: %q %q", n, *wa, *wb)
	}
}

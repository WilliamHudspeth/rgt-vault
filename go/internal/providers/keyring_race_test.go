package providers_test

// RGT-535 review (HIGH-1, HIGH-2, MED-2): a master rotation in one process
// racing an open, restore-previous or migrate in another. Real processes
// (the rotator is a child test binary, paused at a keyring write until the
// parent signals) over the file-backed fake keyring; the per-vault lock
// (keyring-locks/ beside the registry) is a real flock/LockFileEx.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

const (
	envRaceDir = "RGT_KR_RACE_DIR"
	envRaceSc  = "RGT_KR_RACE_SC"
)

func waitFor(p string, d time.Duration) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if _, err := os.Stat(p); err == nil {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// TestKeyringRaceRotator is not a test: it is the rotating child. It
// rotates the vault in $DIR/v and, by scenario:
//   - "die-after-active": pauses after writing :prev (signal "paused",
//     waits for "go"), then dies right after switching the entry in use;
//   - "pause-after-active": pauses after switching the entry in use, then
//     completes the rotation (exit 0 on success);
//   - "pause-after-prev": pauses after writing :prev, then completes.
func TestKeyringRaceRotator(t *testing.T) {
	root := os.Getenv(envRaceDir)
	if root == "" {
		t.Skip("helper process")
	}
	sc := os.Getenv(envRaceSc)
	pause := func() {
		_ = os.WriteFile(filepath.Join(root, "paused"), nil, 0o600)
		if !waitFor(filepath.Join(root, "go"), 30*time.Second) {
			os.Exit(5)
		}
	}
	fake := &providers.FakeKeyringFile{Path: filepath.Join(root, "keyring.json"), Crash: func(op, acct, ph string) {
		prev := strings.HasSuffix(acct, ":prev")
		switch {
		case op == "set" && prev && ph == "after" && (sc == "die-after-active" || sc == "pause-after-prev"):
			pause()
		case op == "set" && !prev && ph == "after" && sc == "die-after-active":
			os.Exit(42)
		case op == "set" && !prev && ph == "after" && sc == "pause-after-active":
			pause()
		}
	}}
	providers.InstallFakeKeyringFile(t, fake)
	p := providers.NewKeyringProvider("", "")
	// The same registry directory as the parent test: the per-vault lock lives beside it, so the
	// rotator and the parent must agree on it to exclude each other.
	p.RegistryPath = filepath.Join(root, "config", providers.KeyringRegistryFile)
	p.Warn = func(string) {}
	v, err := openWith(filepath.Join(root, "v"), p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(3)
	}
	if err := v.RotateMaster(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "rotate:", err)
		os.Exit(4)
	}
	os.Exit(0)
}

type rotator struct {
	cmd  *exec.Cmd
	out  bytes.Buffer
	root string
}

func startRotator(t *testing.T, root, sc string) *rotator {
	t.Helper()
	r := &rotator{root: root}
	r.cmd = exec.Command(os.Args[0], "-test.run=^TestKeyringRaceRotator$", "-test.count=1")
	r.cmd.Env = append(os.Environ(), envRaceDir+"="+root, envRaceSc+"="+sc)
	r.cmd.Stdout, r.cmd.Stderr = &r.out, &r.out
	if err := r.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.cmd.Process.Kill() })
	if !waitFor(filepath.Join(root, "paused"), 30*time.Second) {
		t.Fatalf("rotator never paused: %s", r.out.String())
	}
	return r
}

// resume lets the rotator go on and returns its exit code.
func (r *rotator) resume(t *testing.T) int {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.root, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := r.cmd.Wait()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitCode()
	}
	t.Fatalf("rotator: %v", err)
	return -1
}

// HIGH-1: an ordinary open while another process rotates must never remove
// :prev (it can be the only secret that opens the vault). The open keeps it
// (it cannot take the vault's lock), the rotator then dies after switching
// the entry, and the next open completes the rotation from keychain.json.new
// (RGT-562: it is written before the switch) and confirms the secret.
func TestKeyringRaceOpenDuringRotationKeepsPrev(t *testing.T) {
	providers.SetKeyringLockTimeouts(t, 300*time.Millisecond, 100*time.Millisecond)
	e := newKREnv(t)
	d, id := e.newVault("v", "value")
	r := startRotator(t, e.root, "die-after-active")

	removed := false
	providers.SetConfirmKeyringHook(t, func() { removed = true })
	o, err := openWith(d, e.provider())
	if err != nil {
		t.Fatalf("open during the rotation: %v", err)
	}
	_ = o.Close() // (a read would wait for the rotator's database transaction)
	if removed || !e.warned("keeping the previous master secret") {
		t.Fatalf("the open decided to remove :prev during a rotation (warnings %q)", e.warnings)
	}
	if code := r.resume(t); code != 42 {
		t.Fatalf("rotator exit %d, want 42 (died after the switch): %s", code, r.out.String())
	}
	if _, ok := e.fake.Entries()[e.prevKey(id)]; !ok {
		t.Fatal(":prev is gone: the vault is lost")
	}
	v := e.open(d, e.provider()) // completes the interrupted rotation
	mustGet(t, v, "s", "value")
	_ = v.Close()
	if _, ok := e.fake.Entries()[e.prevKey(id)]; ok {
		t.Fatal(":prev left behind after the open confirmed the new secret")
	}
}

// HIGH-2: restore-previous while another process is between the switch of
// the entry in use and the new keychain.json fails fast (the rotator holds
// the lock) and changes nothing; the rotation then completes and the vault
// opens with the new secret.
func TestKeyringRaceRestoreDuringRotationFailsFast(t *testing.T) {
	t.Cleanup(vault.SetRecoverBudgets(300*time.Millisecond, 300*time.Millisecond))
	providers.SetKeyringLockTimeouts(t, 300*time.Millisecond, 100*time.Millisecond)
	e := newKREnv(t)
	d, id := e.newVault("v", "value")
	r := startRotator(t, e.root, "pause-after-active")
	before := e.fake.Entries()

	// The open that restore-previous starts with meets the rotation between
	// its switch and its commit: with the new keychain already on disk it
	// waits for the rotator's database lock (5 s) and fails, or it finds the
	// keyring lock held. Either way nothing is changed.
	err := e.restorePrevious(d)
	if !errors.Is(err, providers.ErrKeyringBusy) && !errors.Is(err, vault.ErrRotationInProgress) {
		t.Fatalf("restore-previous during a rotation: %v (want ErrKeyringBusy or ErrRotationInProgress)", err)
	}
	after := e.fake.Entries()
	for _, k := range []string{e.ownKey(id), e.prevKey(id)} {
		if before[k] != after[k] {
			t.Fatalf("restore-previous changed %s while failing", k)
		}
	}
	if code := r.resume(t); code != 0 {
		t.Fatalf("rotation did not complete: %d %s", code, r.out.String())
	}
	v := e.open(d, e.provider())
	mustGet(t, v, "s", "value")
	_ = v.Close()
	if _, ok := e.fake.Entries()[e.prevKey(id)]; ok {
		t.Fatal(":prev left after the completed rotation")
	}
}

// HIGH-2, second form: restore-previous that started while the rotation
// was in flight waits for the lock and then re-checks under it: the
// rotation has finished, the current secret opens the vault, nothing is
// restored.
func TestKeyringRaceRestoreRechecksUnderLock(t *testing.T) {
	t.Cleanup(vault.SetRecoverBudgets(300*time.Millisecond, 300*time.Millisecond))
	providers.SetKeyringLockTimeouts(t, 20*time.Second, 100*time.Millisecond)
	e := newKREnv(t)
	d, id := e.newVault("v", "value")
	r := startRotator(t, e.root, "pause-after-active")
	cur := e.fake.Entries()[e.ownKey(id)]

	// The first open fails (the entry already holds the new secret and the
	// rotator still holds the database write lock); then the lock is awaited.
	p := e.provider()
	if _, err := openWith(d, p); !errors.Is(err, vault.ErrRotationInProgress) {
		t.Fatalf("an open during the rotator's pause: %v (want ErrRotationInProgress, \"another process is rotating keys\")", err)
	}
	done := make(chan int, 1)
	go func() { done <- r.resume(t) }()
	unlock, err := p.LockVault()
	if err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != 0 {
		t.Fatalf("rotation: %d %s", code, r.out.String())
	}
	q := e.provider()
	p.ShareLock(q)
	v, err := openWith(d, q)
	if err != nil {
		t.Fatalf("re-check under the lock: %v", err)
	}
	mustGet(t, v, "s", "value")
	_ = v.Close()
	unlock()
	if e.fake.Entries()[e.ownKey(id)] != cur {
		t.Fatal("the entry in use changed")
	}
}

// MED-2: migrate while another process rotates the SHARED entry of the
// same vault fails fast and copies nothing; after the rotation, migrate
// copies the new shared secret and the vault opens with its own entry.
func TestKeyringRaceMigrateDuringSharedRotation(t *testing.T) {
	providers.SetKeyringLockTimeouts(t, 300*time.Millisecond, 100*time.Millisecond)
	e := newKREnv(t)
	d, id := e.newLegacyVault("v", "value")
	r := startRotator(t, e.root, "pause-after-prev")
	p := e.provider()
	v, err := openWith(d, p)
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Close()
	if err := migrateVault(p, d, e.provider); !errors.Is(err, providers.ErrKeyringBusy) {
		t.Fatalf("migrate during a shared rotation: %v", err)
	}
	if _, ok := e.fake.Entries()[e.ownKey(id)]; ok {
		t.Fatal("migrate copied the shared secret while it was being rotated")
	}
	if code := r.resume(t); code != 0 {
		t.Fatalf("rotation: %d %s", code, r.out.String())
	}
	p = e.provider()
	v = e.open(d, p)
	_ = v.Close()
	if err := migrateVault(p, d, e.provider); err != nil {
		t.Fatal(err)
	}
	ents := e.fake.Entries()
	if ents[e.ownKey(id)] != ents[e.sharedKey()] {
		t.Fatal("own entry is not the current shared secret")
	}
	v = e.open(d, e.provider())
	mustGet(t, v, "s", "value")
	_ = v.Close()
}

func errUnwrap() error { return keychain.ErrUnwrapFailed }

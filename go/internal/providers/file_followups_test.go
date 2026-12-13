package providers

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// RGT-545 (PR #67 review) follow-ups.

// The refusal of a rotation while <key>.prev exists must give advice that
// works. "Re-open the vault" clears .prev only when <key>.prev.vault-id names
// the vault; a .prev without that record is kept by every open, so the advice
// there is to check and remove it by hand.
func TestRotateRefusalAdviceMatchesWhatOpenDoes(t *testing.T) {
	a, b, path, oldKey := boundPair(t)
	if _, err := a.RotateMasterSecret(); err != nil {
		t.Fatal(err)
	}
	_ = a.Close() // crashed before the re-wrap: .prev + its record exist

	_, err := b.RotateMasterSecret()
	if err == nil || !strings.Contains(err.Error(), "Re-open the vault once") || strings.Contains(err.Error(), "remove "+PrevPath(path)) {
		t.Fatalf("recorded .prev: %v", err)
	}

	// Legacy / orphaned .prev: no record.
	if err := os.Remove(PrevOwnerPath(path)); err != nil {
		t.Fatal(err)
	}
	_, err = b.RotateMasterSecret()
	if err == nil {
		t.Fatal("rotated with a pending .prev")
	}
	msg := err.Error()
	if strings.Contains(msg, "Re-open the vault") {
		t.Errorf("advice that does not work (re-opening keeps an unrecorded .prev): %v", err)
	}
	for _, want := range []string{PrevPath(path), PrevOwnerPath(path), "opening the vault keeps it", "remove"} {
		if !strings.Contains(msg, want) {
			t.Errorf("advice lacks %q: %v", want, err)
		}
	}
	// The premise of the advice: an open really does keep it.
	cur, _ := b.GetMasterSecret()
	if err := b.ConfirmMasterSecret("vault-1", cur); err != nil {
		t.Fatal(err)
	}
	if prev, err := b.PreviousMasterSecret(); err != nil || string(prev) != string(oldKey) {
		t.Fatalf("open removed an unrecorded .prev: %v", err)
	}
}

// A crash between writing <key>.prev.vault-id and creating <key>.prev leaves
// a harmless stale record. The next open removes it, but only under the key
// lock (a rotation elsewhere is between the two writes while it holds it).
func TestConfirmCleansStalePrevOwner(t *testing.T) {
	_, b, path, key := boundPair(t)
	owner := PrevOwnerPath(path)
	stale := func() {
		t.Helper()
		if err := secfile.ReplaceSecret(owner, []byte("vault-1\n")); err != nil {
			t.Fatal(err)
		}
	}
	gone := func() bool { _, err := os.Lstat(owner); return errors.Is(err, os.ErrNotExist) }

	stale()
	if err := b.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if !gone() {
		t.Fatal("a stale .prev.vault-id survived an open")
	}

	// Another process holds the lock (it may be between the record and
	// .prev): the record is not touched.
	stale()
	unlock, err := secfile.Lock(LockPath(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if gone() {
		t.Fatal("the record was removed while another process held the key lock")
	}
	unlock()
	if err := b.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if !gone() {
		t.Fatal("the record survived once the lock was free")
	}

	// A record whose .prev exists is not stale.
	a, b2, p2, old2 := boundPair(t)
	if _, err := a.RotateMasterSecret(); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()                                                   // crashed before the re-wrap
	if err := b2.ConfirmMasterSecret("vault-1", old2); err != nil { // the key moved on: .prev stays
		t.Fatal(err)
	}
	if _, err := os.Lstat(PrevOwnerPath(p2)); err != nil {
		t.Fatalf("the record of an existing .prev was removed: %v", err)
	}
}

// The "release the key" advice of a vault-binding refusal warns against
// doing it while an unfinished rotation's .prev exists (text pinned).
func TestBindVaultPrevWarning(t *testing.T) {
	a, _, path, _ := boundPair(t)
	other := func() *FileProvider {
		mp, err := NewFileProvider(FileOptions{Path: path, Getenv: env(nil)})
		if err != nil {
			t.Fatal(err)
		}
		return mp.(*FileProvider)
	}
	err := other().BindVault("vault-2")
	if err == nil || !strings.Contains(err.Error(), "remove "+VaultIDPath(path)+" to release the key") ||
		strings.Contains(err.Error(), "Do NOT") {
		t.Fatalf("no pending .prev: %v", err)
	}
	if _, err := a.RotateMasterSecret(); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	err = other().BindVault("vault-2")
	want := ". Do NOT do this now: " + PrevPath(path) + " exists (the previous key of an unfinished rotation, " +
		"which that vault may still need): open that vault first"
	if err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("with a pending .prev: %v", err)
	}
}

// --- a real second process (RGT-545 item 5) ---------------------------------

const holdLockEnv = "RGT_TEST_HOLD_LOCK"

// TestHelperHoldLock is the second process: it takes the key lock, says so,
// and holds it until stdin closes (or it is killed). It does nothing in a
// normal run.
func TestHelperHoldLock(t *testing.T) {
	path := os.Getenv(holdLockEnv)
	if path == "" {
		t.Skip("helper process of TestKeyLockAcrossProcesses")
	}
	unlock, err := secfile.TryLock(path, 5*time.Second)
	if err != nil {
		os.Stdout.WriteString("error: " + err.Error() + "\n")
		os.Exit(3)
	}
	os.Stdout.WriteString("locked\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	unlock()
	os.Exit(0)
}

// <key>.lock really excludes another PROCESS (flock on Unix, LockFileEx on
// Windows: the CI matrix runs this on both), a rotation fails fast with
// ErrKeyLocked while it is held, and the lock is free again when that
// process dies without releasing it (kill -9).
func TestKeyLockAcrossProcesses(t *testing.T) {
	a, _, path, _ := boundPair(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldLock$", "-test.v")
	cmd.Env = append(os.Environ(), holdLockEnv+"="+LockPath(path))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	t.Cleanup(func() {
		_ = stdin.Close()
		if !killed {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	locked := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if l := sc.Text(); l == "locked" || strings.HasPrefix(l, "error:") {
				locked <- l
				return
			}
		}
		locked <- "exited"
	}()
	select {
	case l := <-locked:
		if l != "locked" {
			t.Fatalf("helper process: %s", l)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("helper process did not take the lock")
	}

	old := rotationLockWait
	t.Cleanup(func() { rotationLockWait = old })
	rotationLockWait = 300 * time.Millisecond
	before, _ := os.ReadFile(path)
	if _, err := a.RotateMasterSecret(); !errors.Is(err, ErrKeyLocked) {
		t.Fatalf("rotation while another process holds the lock: %v", err)
	}
	if _, err := a.LockForRotation(); !errors.Is(err, ErrKeyLocked) {
		t.Fatalf("LockForRotation while another process holds the lock: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("a refused rotation changed the key")
	}
	if _, err := os.Lstat(PrevPath(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".prev written by a refused rotation")
	}

	// kill -9: the OS drops the lock with the process.
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
	killed = true
	rotationLockWait = 10 * time.Second
	if _, err := a.RotateMasterSecret(); err != nil {
		t.Fatalf("rotation after the lock holder was killed: %v", err)
	}
	_ = a.Close()
}

// RGT-546 review LOW-3: the stale .prev.vault-id is removed only if .prev is
// STILL absent once the lock is taken. Here the "rotation elsewhere" finishes
// (creates .prev) while the open waits for the lock: the record belongs to it.
func TestStaleOwnerRecheckedUnderLock(t *testing.T) {
	_, b, path, key := boundPair(t)
	if err := secfile.ReplaceSecret(PrevOwnerPath(path), []byte("vault-1\n")); err != nil {
		t.Fatal(err)
	}
	old := confirmLockTimeout
	t.Cleanup(func() { confirmLockTimeout = old })
	confirmLockTimeout = 10 * time.Second

	unlock, err := secfile.Lock(LockPath(path)) // the rotation, between the record and .prev
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	// The open holds a key that is not the current one (the rotation changes
	// it), so it keeps .prev and its record instead of confirming them.
	stale := append([]byte(nil), key...)
	stale[0] ^= 0xff
	go func() { done <- b.ConfirmMasterSecret("vault-1", stale) }()
	time.Sleep(400 * time.Millisecond) // the open is now waiting for the lock
	if err := secfile.CreateSecret(PrevPath(path), []byte("old key material")); err != nil {
		t.Fatal(err)
	}
	unlock() // the rotation is done; the open gets the lock
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the open did not return")
	}
	if _, err := os.Lstat(PrevOwnerPath(path)); err != nil {
		t.Fatalf("the record of a .prev that appeared meanwhile was removed: %v", err)
	}
}

// RGT-546 review nit: the temp files of ReplaceSecret that a kill -9 left
// beside the key (they hold key material) are removed on the next open, under
// the key lock only.
func TestConfirmCleansOrphanTempFiles(t *testing.T) {
	_, b, path, key := boundPair(t)
	dir, base := filepath.Dir(path), filepath.Base(path)
	orphans := []string{
		filepath.Join(dir, "."+base+".tmp-0123456789abcdef"),
		filepath.Join(dir, "."+base+".prev.vault-id.tmp-0123456789abcdef"),
	}
	other := filepath.Join(dir, "."+base+"x.tmp-0123456789abcdef") // not ours
	for _, f := range append(append([]string{}, orphans...), other) {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(f string) bool { _, err := os.Lstat(f); return errors.Is(err, os.ErrNotExist) }

	unlock, err := secfile.Lock(LockPath(path)) // a rotation that may be writing one
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if gone(orphans[0]) || gone(orphans[1]) {
		t.Fatal("temp files removed while another process held the key lock")
	}
	unlock()
	if err := b.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if !gone(orphans[0]) || !gone(orphans[1]) {
		t.Fatal("orphan temp files survived an open")
	}
	if gone(other) {
		t.Fatal("a file that is not a temp file of this key was removed")
	}
	if got, err := b.GetMasterSecret(); err != nil || string(got) != string(key) {
		t.Fatalf("key damaged: %v", err)
	}
}

// RGT-546 review LOW-1: the temp-file cleanup matches exact names. A key
// called master[12].key must not delete the in-progress temp file of ANOTHER
// key (master1.key) in the same folder, which is under that key's own lock.
func TestOrphanCleanupMatchesExactNames(t *testing.T) {
	dir := secureDir(t)
	path := filepath.Join(dir, "master[12].key")
	mp, err := NewFileProvider(FileOptions{Path: path, Getenv: env(nil)})
	if err != nil {
		t.Fatal(err)
	}
	p := mp.(*FileProvider)
	t.Cleanup(func() { _ = p.Close() })
	if err := p.BindVault("vault-1"); err != nil {
		t.Fatal(err)
	}
	if err := p.BootstrapMasterSecret(); err != nil {
		t.Fatal(err)
	}
	key, _ := p.GetMasterSecret()
	mine := filepath.Join(dir, ".master[12].key.tmp-0123456789abcdef")
	others := []string{
		filepath.Join(dir, ".master1.key.tmp-0123456789abcdef"),                  // the glob would match it
		filepath.Join(dir, ".master[12].key.tmp-0123456789abcdeX"),               // not hex
		filepath.Join(dir, ".master[12].key.tmp-0123456789abcdef0"),              // too long
		filepath.Join(dir, ".master[12].key.prev.vault-id.tmp-short"),            // too short
		filepath.Join(dir, ".master[12].key.tmp-0123456789abcdef.prev.vault-id"), // a different file
	}
	for _, f := range append([]string{mine}, others...) {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(mine); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("this key's orphan temp file survived")
	}
	for _, f := range others {
		if _, err := os.Lstat(f); err != nil {
			t.Errorf("%s was removed: %v", filepath.Base(f), err)
		}
	}
}

func warnedProvider(t *testing.T, path string, warns *[]string) *FileProvider {
	t.Helper()
	mp, err := NewFileProvider(FileOptions{Path: path, Getenv: env(nil), Warn: func(s string) { *warns = append(*warns, s) }})
	if err != nil {
		t.Fatal(err)
	}
	p := mp.(*FileProvider)
	if err := p.BindVault("vault-1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// Kilo: a directory that cannot be listed leaves orphan temp files that hold
// key material; the open still works, and says so once.
func TestCleanupWarnsWhenDirectoryCannotBeListed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	_, _, path, key := boundPair(t)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o300); err != nil { // search + write, no read: the key opens, the listing fails
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	var warns []string
	p := warnedProvider(t, path, &warns)
	if err := p.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatalf("the open failed over a directory it cannot list: %v", err)
	}
	if err := p.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, w := range warns {
		if strings.Contains(w, "cannot list") && strings.Contains(w, "by hand") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one 'cannot list' warning, got %d in %q", n, warns)
	}
}

// Kilo: a stale record that cannot be removed is reported, with what to do.
func TestCleanupWarnsWhenStaleRecordCannotBeRemoved(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX modes, non-root")
	}
	_, _, path, key := boundPair(t)
	if err := secfile.ReplaceSecret(PrevOwnerPath(path), []byte("vault-1\n")); err != nil {
		t.Fatal(err)
	}
	unlock, err := secfile.Lock(LockPath(path)) // make the lock file exist, then free it
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil { // nothing can be removed
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	var warns []string
	p := warnedProvider(t, path, &warns)
	if err := p.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatalf("the open failed over a record it cannot remove: %v", err)
	}
	found := false
	for _, w := range warns {
		if strings.Contains(w, "could not remove the leftover record") && strings.Contains(w, PrevOwnerPath(path)) && strings.Contains(w, "by hand") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no warning about the record: %q", warns)
	}
	if _, err := os.Lstat(PrevOwnerPath(path)); err != nil {
		t.Fatal("the record was removed from a read-only directory?")
	}
}

// The cleanup only ever unlinks the exact entry: a swapped-in symlink is
// removed as the link, never followed; a directory with the temp name is not
// removed with its contents (os.Remove, never RemoveAll).
func TestCleanupNeverFollowsOrRecurses(t *testing.T) {
	_, b, path, key := boundPair(t)
	dir, base := filepath.Dir(path), filepath.Base(path)
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "."+base+".tmp-0123456789abcdef")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(dir, "."+base+".tmp-fedcba9876543210")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(subdir, "keep")
	if err := os.WriteFile(inside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmMasterSecret("vault-1", key); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "precious" {
		t.Fatalf("the link's target was touched: %q %v", got, err)
	}
	if _, err := os.ReadFile(inside); err != nil {
		t.Fatalf("a directory with a temp-file name was removed with its contents: %v", err)
	}
}

// Kilo: when the record cannot be read the refusal says that, not "missing".
func TestRotateRefusalSaysWhyTheRecordIsUnusable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	a, b, path, _ := boundPair(t)
	if _, err := a.RotateMasterSecret(); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	rec := PrevOwnerPath(path)
	// In order: each case changes the record the next one starts from.
	for _, c := range []struct {
		name  string
		setup func()
		want  string
		not   string
	}{
		{"group-readable record", func() { _ = os.Chmod(rec, 0o644) }, "exists but cannot be used", "is missing"},
		{"oversized record", func() {
			_ = os.Chmod(rec, 0o600)
			_ = os.WriteFile(rec, bytes.Repeat([]byte("v"), 300), 0o600)
		}, "exists but cannot be used", "is missing"},
		{"another vault", func() { _ = os.WriteFile(rec, []byte("vault-9\n"), 0o600) }, "names another vault (vault-9)", "cannot be used"},
		{"missing", func() { _ = os.Remove(rec) }, "is missing", "cannot be used"},
	} {
		c.setup()
		_, err := b.RotateMasterSecret()
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), c.not) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

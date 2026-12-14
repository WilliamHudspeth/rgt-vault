package providers

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// useScratchBase (process-global seams: the tests do not run in parallel) points the tmpfs scratch selection at a fresh directory the
// test owns and treats it as a tmpfs (t.TempDir may be a disk, which the real
// check would refuse). It returns the base.
func useScratchBase(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	oldBases, oldOK, oldWarn := scratchBases, scratchBaseOK, tpmWarn
	scratchBases = func() []string { return []string{base} }
	scratchBaseOK = func(string) error { return nil }
	tpmWarn = func(string) { t.Errorf("unexpected scratch warning") }
	warnedDiskScratch.Store(false)
	t.Cleanup(func() {
		scratchBases, scratchBaseOK, tpmWarn = oldBases, oldOK, oldWarn
		warnedDiskScratch.Store(false)
	})
	return base
}

// useNoTmpfs makes every candidate base unusable and returns the warnings.
func useNoTmpfs(t *testing.T) *[]string {
	t.Helper()
	var warnings []string
	oldBases, oldOK, oldWarn := scratchBases, scratchBaseOK, tpmWarn
	scratchBases = func() []string { return []string{"/nonexistent-tmpfs-a", "/nonexistent-tmpfs-b"} }
	scratchBaseOK = func(string) error { return errors.New("not a tmpfs") }
	tpmWarn = func(s string) { warnings = append(warnings, s) }
	warnedDiskScratch.Store(false)
	t.Cleanup(func() {
		scratchBases, scratchBaseOK, tpmWarn = oldBases, oldOK, oldWarn
		warnedDiskScratch.Store(false)
	})
	return &warnings
}

// The scratch directory the runner saw at tpm2_unseal is on the preferred
// base for BOTH unseal and seal, and is gone afterwards.
func TestTPMScratchOnPreferredBase(t *testing.T) {
	base := useScratchBase(t)
	_, priv, pub := sealedFixture(t)
	f := newFakeTPM(bytes.Repeat([]byte{1}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if c.Name != "tpm2_unseal" {
			continue
		}
		out := argAfter(t, c, "-o")
		if !strings.HasPrefix(out, base+string(filepath.Separator)) {
			t.Errorf("unseal target %s is not under %s", out, base)
		}
	}
	if left := dirNames(t, base); len(left) != 0 {
		t.Errorf("scratch left on the tmpfs base: %v", left)
	}
}

// Without a tmpfs the old location is used, and loudly (once), never silently.
func TestTPMScratchDiskFallbackWarns(t *testing.T) {
	warnings := useNoTmpfs(t)
	dir, priv, pub := sealedFixture(t)
	f := newFakeTPM(bytes.Repeat([]byte{1}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
	for i := 0; i < 2; i++ {
		if _, err := p.GetMasterSecret(); err != nil {
			t.Fatal(err)
		}
	}
	if len(*warnings) != 1 {
		t.Fatalf("want exactly one warning, got %d: %v", len(*warnings), *warnings)
	}
	w := (*warnings)[0]
	for _, want := range []string{"WARNING", "no tmpfs", "not a tmpfs", dir, EnvTPMRequireTmpfs} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q lacks %q", w, want)
		}
	}
	for _, c := range f.calls {
		if c.Name == "tpm2_unseal" {
			if got := filepath.Dir(filepath.Dir(argAfter(t, c, "-o"))); got != dir {
				t.Errorf("fallback scratch parent %s, want the blob dir %s", got, dir)
			}
		}
	}
	if left := dirNamesNoLock(t, dir); len(left) != 2 {
		t.Errorf("leftovers beside the blobs: %v", left)
	}
}

// VAULT_TPM_REQUIRE_TMPFS=1 fails closed: no tool runs, nothing is written.
func TestTPMScratchRequireTmpfsFailsClosed(t *testing.T) {
	warnings := useNoTmpfs(t)
	t.Setenv(EnvTPMRequireTmpfs, "1")
	dir, priv, pub := sealedFixture(t)
	f := newFakeTPM(bytes.Repeat([]byte{1}, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
	_, err := p.GetMasterSecret()
	if !errors.Is(err, ErrTPM) || !strings.Contains(err.Error(), EnvTPMRequireTmpfs) {
		t.Fatalf("unseal: %v", err)
	}
	if _, _, err := sealTPM(t.Context(), f.Run, []byte("s"), filepath.Join(dir, "out"), nil, ""); !errors.Is(err, ErrTPM) {
		t.Fatalf("seal: %v", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("tools ran: %v", f.names())
	}
	if len(*warnings) != 0 {
		t.Errorf("fail-closed must not also fall back: %v", *warnings)
	}
	if left := dirNames(t, dir); len(left) != 3 { // the blobs and the (empty) seal output dir
		t.Errorf("leftovers: %v", left)
	}
	if left := dirNames(t, filepath.Join(dir, "out")); len(left) != 0 {
		t.Errorf("seal wrote into the output dir: %v", left)
	}
}

// A candidate that is refused is skipped for the next one.
func TestTPMScratchSkipsRefusedBase(t *testing.T) {
	good := useScratchBase(t)
	bad := t.TempDir()
	scratchBases = func() []string { return []string{bad, good} }
	scratchBaseOK = func(d string) error {
		if d == bad {
			return errors.New("not a tmpfs")
		}
		return nil
	}
	sc, err := newTPMScratch(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Remove()
	if filepath.Dir(sc.Dir) != good {
		t.Fatalf("scratch %s not under %s", sc.Dir, good)
	}
	if left := dirNames(t, bad); len(left) != 0 {
		t.Fatalf("refused base was used: %v", left)
	}
}

// A panic inside the runner (a bug, or a caller that recovers) still wipes and
// removes the scratch directory, with the plaintext in it.
func TestTPMScratchRemovedOnPanic(t *testing.T) {
	base := useScratchBase(t)
	_, priv, pub := sealedFixture(t)
	f := newFakeTPM(bytes.Repeat([]byte{9}, 32))
	inner := f.handle
	var plain string
	f.handle = func(c call) ([]byte, error) {
		out, err := inner(c)
		if c.Name == "tpm2_unseal" {
			plain = argAfter(t, c, "-o")
			panic("boom")
		}
		return out, err
	}
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = p.GetMasterSecret()
	}()
	if plain == "" {
		t.Fatal("unseal never ran")
	}
	if _, err := os.Stat(plain); !os.IsNotExist(err) {
		t.Errorf("plaintext file survived the panic: %v", err)
	}
	if left := dirNames(t, base); len(left) != 0 {
		t.Errorf("scratch survived the panic: %v", left)
	}
}

// Every failure path removes the scratch directory too.
func TestTPMScratchRemovedOnToolFailure(t *testing.T) {
	for _, tool := range []string{"tpm2_createprimary", "tpm2_load", "tpm2_startauthsession", "tpm2_policypcr", "tpm2_unseal"} {
		base := useScratchBase(t)
		_, priv, pub := sealedFixture(t)
		f := newFakeTPM(bytes.Repeat([]byte{9}, 32))
		f.failTool, f.failErr = tool, &ExitError{Code: 1}
		p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
		if _, err := p.GetMasterSecret(); !errors.Is(err, ErrTPM) {
			t.Fatalf("%s: %v", tool, err)
		}
		if left := dirNames(t, base); len(left) != 0 {
			t.Errorf("%s: scratch left: %v", tool, left)
		}
	}
}

// aged makes path look old.
func aged(t *testing.T, path string, age time.Duration) {
	t.Helper()
	old := time.Now().Add(-age)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

// mkScratch makes a scratch-looking directory with a plaintext file and, when
// withLock, a (free) lock file; both are aged.
func mkScratch(t *testing.T, base, name string, withLock bool, age time.Duration) string {
	t.Helper()
	d := filepath.Join(base, name)
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "unseal.out"), []byte("PLAINTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if withLock {
		l := filepath.Join(d, scratchLockName)
		if err := os.WriteFile(l, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		aged(t, l, age)
	}
	aged(t, d, age)
	return d
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// A killed process cannot run its defers: the next start removes the scratch
// directory it left, judged by its LOCK (not by a process id, which is wrong
// across PID namespaces), and only unlinks it.
func TestTPMScratchStaleSweep(t *testing.T) {
	base := useScratchBase(t)
	oldGrace := scratchLockGrace
	scratchLockGrace = time.Second
	t.Cleanup(func() { scratchLockGrace = oldGrace })

	if scratchLocksSupported {
		freeLock := mkScratch(t, base, scratchPrefix+"free-lock", true, time.Minute) // owner gone
		if runtime.GOOS == "linux" {
			// A handle kept open shows what the sweeper does to the file: unlink only.
			held, err := os.Open(filepath.Join(freeLock, "unseal.out"))
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			sweepScratch(base, scratchPrefix)
			got := make([]byte, 9)
			if _, err := held.Read(got); err != nil || string(got) != "PLAINTEXT" {
				t.Errorf("sweeper must not overwrite files, read %q %v", got, err)
			}
		} else {
			sweepScratch(base, scratchPrefix)
		}
		if exists(freeLock) {
			t.Error("a directory with a free lock survived")
		}

		fresh := mkScratch(t, base, scratchPrefix+"fresh-lock", true, 0)
		sweepScratch(base, scratchPrefix)
		if !exists(fresh) {
			t.Error("a directory whose lock file was just created must be spared (owner about to lock it)")
		}
	}

	// No lock file: age rule only, and a future mtime is never old.
	oldNoLock := mkScratch(t, base, scratchPrefix+"old-nolock", false, 2*scratchStaleAge)
	youngNoLock := mkScratch(t, base, scratchPrefix+"young-nolock", false, time.Hour)
	future := mkScratch(t, base, scratchPrefix+"future-nolock", false, -48*time.Hour)
	foreign := mkScratch(t, base, "unrelated-dir", true, 2*scratchStaleAge)
	link := filepath.Join(base, scratchPrefix+"link")
	if err := os.Symlink(foreign, link); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	sweepScratch(base, scratchPrefix)
	if exists(oldNoLock) {
		t.Error("an old directory without a lock survived")
	}
	for _, d := range []string{youngNoLock, future, foreign} {
		if !exists(filepath.Join(d, "unseal.out")) {
			t.Errorf("%s must not be touched", filepath.Base(d))
		}
	}
	if exists(link) {
		if !exists(filepath.Join(foreign, "unseal.out")) {
			t.Error("sweep followed a symlink")
		}
	}

	// A directory that is not ours is left alone, whatever its lock.
	if scratchLocksSupported {
		theirs := mkScratch(t, base, scratchPrefix+"theirs", true, time.Minute)
		old := scratchOwnedByUs
		scratchOwnedByUs = func(os.FileInfo) bool { return false }
		sweepScratch(base, scratchPrefix)
		scratchOwnedByUs = old
		if !exists(theirs) {
			t.Error("a directory owned by someone else was removed")
		}
	}
}

// A live owner's directory is never removed, however old, and whatever name it
// has: its lock says it is alive (the case the old process-id test got wrong in
// another PID namespace).
func TestTPMScratchLiveOwnerSurvivesSweep(t *testing.T) {
	if !scratchLocksSupported {
		t.Skip("no scratch locks on this OS")
	}
	base := useScratchBase(t)
	oldGrace := scratchLockGrace
	scratchLockGrace = 0
	t.Cleanup(func() { scratchLockGrace = oldGrace })
	sc, err := newTPMScratch(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Remove()
	out := filepath.Join(sc.Dir, "unseal.out")
	if err := os.WriteFile(out, []byte("PLAINTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}
	aged(t, filepath.Join(sc.Dir, scratchLockName), 48*time.Hour)
	aged(t, sc.Dir, 48*time.Hour)
	for i := 0; i < 3; i++ {
		sweepScratch(base, scratchPrefix)
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "PLAINTEXT" {
		t.Fatalf("live scratch damaged: %q %v", b, err)
	}
	sc.Remove()
	if exists(sc.Dir) {
		t.Error("Remove left the directory")
	}
}

// Many unseals racing a sweeper (the sweeper another process of the same user,
// in another PID namespace, sharing the tmpfs) never see a damaged secret: not
// an error, and above all not an all-zero secret.
func TestTPMScratchVictimVersusSweeper(t *testing.T) {
	if !scratchLocksSupported {
		t.Skip("no scratch locks on this OS")
	}
	base := useScratchBase(t)
	oldGrace := scratchLockGrace
	scratchLockGrace = 0 // the worst case for the victim
	t.Cleanup(func() { scratchLockGrace = oldGrace })
	// With no grace a sweeper can, rarely, win the instant between a new lock
	// file and its flock, many times running; the victim then falls back (with a
	// warning) to the blob directory. Correctness is what is asserted below.
	tpmWarn = func(string) {}
	_, priv, pub := sealedFixture(t)
	want := bytes.Repeat([]byte{0x5a}, 32)
	f := newFakeTPM(want)
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				sweepScratch(base, scratchPrefix)
			}
		}
	}()
	n := 100
	if testing.Short() {
		n = 40
	}
	for i := 0; i < n; i++ {
		got, err := p.GetMasterSecret()
		if err != nil || !bytes.Equal(got, want) {
			close(stop)
			<-done
			t.Fatalf("iteration %d: %x %v", i, got, err)
		}
	}
	close(stop)
	<-done
}

// An all-zero unseal result is refused (a wiped file, a bug), not returned.
func TestTPMUnsealRefusesAllZeroSecret(t *testing.T) {
	useScratchBase(t)
	_, priv, pub := sealedFixture(t)
	f := newFakeTPM(make([]byte, 32))
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
	got, err := p.GetMasterSecret()
	if !errors.Is(err, ErrTPM) || got != nil {
		t.Fatalf("got %x %v", got, err)
	}
	// A secret with a single non-zero byte is fine.
	b := make([]byte, 32)
	b[31] = 1
	p2, _ := NewTPMProvider(priv, pub, WithRunner(newFakeTPM(b).Run))
	if got, err := p2.GetMasterSecret(); err != nil || !bytes.Equal(got, b) {
		t.Fatalf("%x %v", got, err)
	}
}

// verifyPrivateDir: ours, a directory, 0700.
func TestVerifyPrivateDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	root := t.TempDir()
	ok := filepath.Join(root, "ok")
	_ = os.Mkdir(ok, 0o700)
	_ = os.Chmod(ok, 0o700)
	if err := verifyPrivateDir(ok); err != nil {
		t.Fatalf("0700 dir refused: %v", err)
	}
	open := filepath.Join(root, "open")
	_ = os.Mkdir(open, 0o755)
	_ = os.Chmod(open, 0o755)
	if verifyPrivateDir(open) == nil {
		t.Error("0755 directory accepted")
	}
	file := filepath.Join(root, "file")
	_ = os.WriteFile(file, nil, 0o700)
	if verifyPrivateDir(file) == nil {
		t.Error("a file accepted")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(ok, link); err != nil {
		t.Fatal(err)
	}
	if verifyPrivateDir(link) == nil {
		t.Error("a symlink to a 0700 directory accepted")
	}
	if verifyPrivateDir(filepath.Join(root, "missing")) == nil {
		t.Error("a missing path accepted")
	}
}

// zeroAndRemove never follows a symlink: the link goes, its target is kept.
func TestZeroAndRemoveDoesNotFollowSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("KEEP-ME"), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	zeroAndRemove(link)
	if b, _ := os.ReadFile(target); string(b) != "KEEP-ME" {
		t.Fatalf("the symlink's target was overwritten: %q", b)
	}
	if exists(link) {
		t.Error("link not removed")
	}
}

// Remove overwrites the plaintext with zeros before it unlinks it. An
// open handle keeps the inode readable after the unlink, which is how the zeros
// are seen; Windows refuses to delete an open file, so there only the removal
// is checked.
func TestRemoveScratchZeroesFiles(t *testing.T) {
	base := t.TempDir()
	d := filepath.Join(base, "s")
	_ = os.Mkdir(d, 0o700)
	f := filepath.Join(d, "unseal.out")
	_ = os.WriteFile(f, []byte("PLAINTEXT"), 0o600)
	if runtime.GOOS == "windows" {
		(&tpmScratch{Dir: d}).Remove()
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatal("directory not removed")
		}
		return
	}
	held, err := os.Open(f)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	(&tpmScratch{Dir: d}).Remove()
	if _, err := os.Stat(d); !os.IsNotExist(err) {
		t.Fatal("directory not removed")
	}
	got := make([]byte, 9)
	if _, err := held.Read(got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, make([]byte, 9)) {
		t.Fatalf("file content not wiped before the unlink: %q", got)
	}
}

// newTPMScratch itself sweeps before creating, so the next unseal after a kill
// cleans up without any separate call.
func TestTPMScratchSweptAtNextStart(t *testing.T) {
	base := useScratchBase(t)
	stale := mkScratch(t, base, scratchPrefix+"killed", false, 2*scratchStaleAge)
	_, priv, pub := sealedFixture(t)
	p, _ := NewTPMProvider(priv, pub, WithRunner(newFakeTPM([]byte("s")).Run))
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatal(err)
	}
	if exists(stale) {
		t.Fatalf("stale scratch not swept: %v", dirNames(t, base))
	}
}

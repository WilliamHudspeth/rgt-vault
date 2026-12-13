package providers

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
	if left := dirNames(t, dir); len(left) != 2 {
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
	dir, err := newTPMScratch(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer removeScratch(dir)
	if filepath.Dir(dir) != good {
		t.Fatalf("scratch %s not under %s", dir, good)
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

// A killed process cannot run its defers: the next start removes the scratch
// directory (with the plaintext) it left, but never a live process's.
func TestTPMScratchStaleSweep(t *testing.T) {
	base := useScratchBase(t)
	mk := func(name string, age time.Duration) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "unseal.out"), []byte("PLAINTEXT"), 0o600); err != nil {
			t.Fatal(err)
		}
		if age > 0 {
			old := time.Now().Add(-age)
			_ = os.Chtimes(d, old, old)
		}
		return d
	}
	oldNoPid := mk(scratchPrefix+"123456789", 2*scratchStaleAge) // no pid in the name: age rule
	oldOtherPid := mk(scratchPrefix+"1-abc", 2*scratchStaleAge)  // pid 1 is alive, but the directory is ancient
	freshOwn := mk(scratchPrefix+strconv.Itoa(os.Getpid())+"-live", 0)
	ancientOwn := mk(scratchPrefix+strconv.Itoa(os.Getpid())+"-slow", 2*scratchStaleAge) // our own process: never swept
	freshNoPid := mk(scratchPrefix+"987654321", 0)
	foreign := mk("unrelated-dir", 2*scratchStaleAge)
	link := filepath.Join(base, scratchPrefix+"1-link")
	if err := os.Symlink(foreign, link); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	var deadPid string
	if runtime.GOOS == "linux" {
		c := exec.Command("true")
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
		deadPid = strconv.Itoa(c.Process.Pid)
	}
	deadDir := ""
	if deadPid != "" {
		deadDir = mk(scratchPrefix+deadPid+"-x", 0) // fresh, but its process is gone
	}

	sweepScratch(base, scratchPrefix)

	for _, d := range []string{oldNoPid, oldOtherPid, deadDir} {
		if d == "" {
			continue
		}
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Errorf("stale scratch %s survived: %v", filepath.Base(d), err)
		}
	}
	for _, d := range []string{freshOwn, ancientOwn, freshNoPid, foreign} {
		if _, err := os.Stat(filepath.Join(d, "unseal.out")); err != nil {
			t.Errorf("%s must not be touched: %v", filepath.Base(d), err)
		}
	}
	if _, err := os.Lstat(link); err == nil {
		if _, err := os.Stat(filepath.Join(foreign, "unseal.out")); err != nil {
			t.Errorf("sweep followed a symlink: %v", err)
		}
	}
}

// newTPMScratch itself sweeps before creating, so the next unseal after a kill
// cleans up without any separate call.
func TestTPMScratchSweptAtNextStart(t *testing.T) {
	base := useScratchBase(t)
	stale := filepath.Join(base, scratchPrefix+"55555555")
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * scratchStaleAge)
	_ = os.Chtimes(stale, old, old)
	_, priv, pub := sealedFixture(t)
	p, _ := NewTPMProvider(priv, pub, WithRunner(newFakeTPM([]byte("s")).Run))
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatal(err)
	}
	if left := dirNames(t, base); len(left) != 0 {
		t.Fatalf("stale scratch not swept: %v", left)
	}
}

// removeScratch overwrites the plaintext with zeros before it unlinks it. An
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
		removeScratch(d)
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
	removeScratch(d)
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

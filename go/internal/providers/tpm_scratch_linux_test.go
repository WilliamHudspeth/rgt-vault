//go:build linux

package providers

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func isTmpfs(t *testing.T, dir string) bool {
	t.Helper()
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(dir, &sfs); err != nil {
		t.Fatal(err)
	}
	return uint32(sfs.Type) == tmpfsMagic || uint32(sfs.Type) == ramfsMagic
}

// The real check (not the test seam) accepts /dev/shm and a tmpfs
// $XDG_RUNTIME_DIR, refuses a disk directory, and checks ownership.
func TestPlatformScratchBaseOK(t *testing.T) {
	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() && isTmpfs(t, "/dev/shm") {
		if err := platformScratchBaseOK("/dev/shm"); err != nil {
			t.Errorf("/dev/shm refused: %v", err)
		}
	} else {
		t.Log("no tmpfs /dev/shm here")
	}
	disk := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(disk, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(disk, 0o700) // ours and private: only the file system type can refuse it
	if !isTmpfs(t, disk) {
		if err := platformScratchBaseOK(disk); err == nil {
			t.Errorf("disk directory %s accepted as scratch base", disk)
		}
	}
	if err := platformScratchBaseOK(filepath.Join(disk, "missing")); err == nil {
		t.Error("missing directory accepted")
	}
	f := filepath.Join(disk, "file")
	_ = os.WriteFile(f, nil, 0o600)
	if err := platformScratchBaseOK(f); err == nil {
		t.Error("a file accepted")
	}
	// World-writable without the sticky bit could be swapped by others, even on a tmpfs.
	if isTmpfs(t, "/dev/shm") {
		d, err := os.MkdirTemp("/dev/shm", "rgt-test-")
		if err != nil {
			t.Skip("cannot create a directory in /dev/shm")
		}
		defer os.RemoveAll(d)
		_ = os.Chmod(d, 0o777)
		if err := platformScratchBaseOK(d); err == nil {
			t.Error("world-writable non-sticky directory accepted")
		}
		_ = os.Chmod(d, os.ModeSticky|0o777)
		if err := platformScratchBaseOK(d); err != nil {
			t.Errorf("sticky world-writable tmpfs directory refused: %v", err)
		}
	}
}

// End to end with the real selection: the unseal target of the fake tools
// really is on a tmpfs, and nothing is left.
func TestTPMUnsealRealScratchIsTmpfs(t *testing.T) {
	if platformScratchBaseOK("/dev/shm") != nil {
		if d := os.Getenv("XDG_RUNTIME_DIR"); d == "" || platformScratchBaseOK(d) != nil {
			t.Skip("no tmpfs scratch base on this machine")
		}
	}
	oldWarn := tpmWarn
	tpmWarn = func(s string) { t.Errorf("unexpected warning: %s", s) }
	defer func() { tpmWarn = oldWarn }()
	_, priv, pub := sealedFixture(t)
	f := newFakeTPM([]byte("0123456789abcdef0123456789abcdef"))
	var out string
	inner := f.handle
	f.handle = func(c call) ([]byte, error) {
		if c.Name == "tpm2_unseal" {
			out = argAfter(t, c, "-o")
			if !isTmpfs(t, filepath.Dir(out)) {
				t.Errorf("unseal target %s is not on a tmpfs", out)
			}
		}
		return inner(c)
	}
	p, _ := NewTPMProvider(priv, pub, WithRunner(f.Run))
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatal(err)
	}
	if out == "" {
		t.Fatal("unseal never ran")
	}
	if _, err := os.Stat(filepath.Dir(out)); !os.IsNotExist(err) {
		t.Errorf("scratch survived: %v", err)
	}
}

// checkBaseOwnership: another user's private directory is refused, a
// world-writable one only when sticky, our own accepted.
func TestCheckBaseOwnership(t *testing.T) {
	const me, other = 1000, 2000
	for _, tc := range []struct {
		name string
		mode os.FileMode
		uid  int
		ok   bool
	}{
		{"mine 0700", 0o700, me, true},
		{"mine 0755", 0o755, me, true},
		{"theirs 0700", 0o700, other, false},
		{"theirs 0755", 0o755, other, false},
		{"theirs 1777", os.ModeSticky | 0o777, other, true},
		{"mine 0777 not sticky", 0o777, me, false},
		{"theirs 0770 not sticky", 0o770, other, false},
	} {
		err := checkBaseOwnership(tc.mode, tc.uid, me)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// The helper process of TestTPMScratchLockAcrossProcesses: it creates a scratch
// directory on the base it is given, prints the path, and holds it until its
// stdin closes or it is killed.
func TestScratchHolderProcess(t *testing.T) {
	base := os.Getenv("RGT_SCRATCH_HOLDER_BASE")
	if base == "" {
		t.Skip("helper process of TestTPMScratchLockAcrossProcesses")
	}
	sc, err := createScratchIn(base, scratchPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sc.Dir, "unseal.out"), []byte("PLAINTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString(sc.Dir + "\n")
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
	sc.Remove()
}

// The real thing across PROCESSES: while the holder lives, a sweep here leaves
// its directory (and its files, byte for byte) alone; once it is killed -9 the
// next sweep removes the directory.
func TestTPMScratchLockAcrossProcesses(t *testing.T) {
	base := useScratchBase(t)
	oldGrace := scratchLockGrace
	scratchLockGrace = 0
	t.Cleanup(func() { scratchLockGrace = oldGrace })

	cmd := exec.Command(os.Args[0], "-test.run=^TestScratchHolderProcess$")
	cmd.Env = append(os.Environ(), "RGT_SCRATCH_HOLDER_BASE="+base)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	defer stdin.Close()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("holder did not report a directory: %v", err)
	}
	dir := line[:len(line)-1]

	aged(t, filepath.Join(dir, scratchLockName), time.Hour)
	aged(t, dir, 48*time.Hour)
	for i := 0; i < 3; i++ {
		sweepScratch(base, scratchPrefix)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "unseal.out")); err != nil || string(b) != "PLAINTEXT" {
		t.Fatalf("a live process's scratch was damaged: %q %v", b, err)
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_, _ = cmd.Process.Wait()
	sweepScratch(base, scratchPrefix)
	if exists(dir) {
		t.Fatal("the scratch of a killed process was not swept")
	}
}

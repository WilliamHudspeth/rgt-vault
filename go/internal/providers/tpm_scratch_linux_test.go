//go:build linux

package providers

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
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

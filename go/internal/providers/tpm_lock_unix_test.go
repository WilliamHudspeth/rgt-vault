//go:build unix

package providers

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A lock file this user cannot write (another account made it, 0400 here) is
// still locked, read-only: an install holding it makes the unseal wait, and
// then fail with the timeout, instead of loading at once (PR 109 review LOW-1).
func TestTPMUnsealWaitsOnAnUnwritableLockFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode")
	}
	useScratchBase(t)
	priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
	run := &pairRunner{}
	p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
	if err := os.WriteFile(p.lockPath(), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(p.lockPath(), syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	old := tpmReadLockWait
	tpmReadLockWait = 300 * time.Millisecond
	t.Cleanup(func() { tpmReadLockWait = old })
	_, err = p.GetMasterSecret()
	if !errors.Is(err, ErrTPM) || !strings.Contains(err.Error(), "installing") {
		t.Fatalf("got %v", err)
	}
	if run.loads != 0 {
		t.Errorf("tpm2_load ran %d times while another process held the lock", run.loads)
	}
	// Released: the same unwritable file now lets the unseal through.
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	if _, err := p.GetMasterSecret(); err != nil {
		t.Fatalf("after the holder let go: %v", err)
	}
}

// A planted symlink or FIFO in place of the lock file fails the unseal closed.
func TestTPMUnsealFailsClosedOnAnInsecureLockFile(t *testing.T) {
	useScratchBase(t)
	for _, kind := range []string{"symlink", "fifo"} {
		priv, pub := pairFixture(t, bytes.Repeat([]byte{0x11}, 32))
		run := &pairRunner{}
		p, _ := NewTPMProvider(priv, pub, WithRunner(run.Run))
		switch kind {
		case "symlink":
			if err := os.Symlink("/etc/hostname", p.lockPath()); err != nil {
				t.Fatal(err)
			}
		case "fifo":
			if err := syscall.Mkfifo(p.lockPath(), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := p.GetMasterSecret(); !errors.Is(err, ErrTPM) {
			t.Errorf("%s: got %v, want an ErrTPM failure", kind, err)
		}
		if run.loads != 0 {
			t.Errorf("%s: tpm2_load ran without the lock", kind)
		}
	}
}

// A read-only blob directory (no lock file can be made there) loads without the
// lock, and says so once.
func TestTPMUnsealInReadOnlyDirectoryWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode")
	}
	useScratchBase(t)
	var warnings []string
	oldWarn := tpmWarn
	t.Cleanup(func() { tpmWarn = oldWarn })
	tpmWarn = func(s string) { warnings = append(warnings, s) }
	warnedUnlockedLoad.Store(false)
	t.Cleanup(func() { warnedUnlockedLoad.Store(false) })
	secret := bytes.Repeat([]byte{0x11}, 32)
	priv, pub := pairFixture(t, secret)
	p, _ := NewTPMProvider(priv, pub, WithRunner((&pairRunner{}).Run))
	dir := strings.TrimSuffix(priv, "/master_secret.priv")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	for i := 0; i < 2; i++ {
		if got, err := p.GetMasterSecret(); err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("read-only directory: %x %v", got, err)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "cannot be used") {
		t.Fatalf("warnings %v", warnings)
	}
}

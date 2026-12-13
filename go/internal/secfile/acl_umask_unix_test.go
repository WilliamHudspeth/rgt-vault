//go:build unix

package secfile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// MkdirAllPrivate makes the directories it creates private even when the
// umask would have left them otherwise (review LOW-3, mutant M2): without the
// TightenDir call a umask of 0200 leaves mode 0500.
func TestMkdirAllPrivateOverridesUmask(t *testing.T) {
	base := t.TempDir()
	old := syscall.Umask(0o200)
	defer syscall.Umask(old)
	d := filepath.Join(base, "made")
	if err := MkdirAllPrivate(d); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(d)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v %v", fi, err)
	}
}

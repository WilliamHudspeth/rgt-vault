//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks"
)

// Every kind of thing at the freeze path freezes, and every lstat error
// other than "does not exist" freezes too (fail closed). Adopted from the
// RGT-540 review.
func TestReview540_FreezeFileKinds(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "regular")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(d, "dir")
	_ = os.Mkdir(dir, 0o700)
	fifo := filepath.Join(d, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(d, "dangling")
	_ = os.Symlink(filepath.Join(d, "nowhere"), dangling)
	loopA, loopB := filepath.Join(d, "la"), filepath.Join(d, "lb")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)
	for name, p := range map[string]string{
		"regular": file, "dir": dir, "fifo": fifo, "dangling symlink": dangling, "symlink loop": loopA,
		"ELOOP in parent": filepath.Join(loopA, "freeze"),
		"ENOTDIR parent":  filepath.Join(file, "freeze"),
		"ENAMETOOLONG":    filepath.Join(d, strings.Repeat("a", 300)),
	} {
		if !hooks.FreezeFileAsserted(p) {
			t.Errorf("%s: not frozen (fail open)", name)
		}
	}
	if hooks.FreezeFileAsserted(filepath.Join(d, "absent")) {
		t.Error("an absent file freezes")
	}
}

//go:build windows

package captoken

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenKeyNoFollowWindows(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "k")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openKeyNoFollow(target)
	if err != nil {
		t.Fatalf("a regular file: %v", err)
	}
	_ = f.Close()
	link := filepath.Join(dir, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not permitted (%v)", err)
	}
	if f, err := openKeyNoFollow(link); err == nil {
		_ = f.Close()
		t.Fatal("openKeyNoFollow followed a symlink")
	}
}

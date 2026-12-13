//go:build windows

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenNoReparse(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "k")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := OpenNoReparse(target)
	if err != nil {
		t.Fatalf("a regular file: %v", err)
	}
	_ = f.Close()
	if _, err := OpenNoReparse(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := OpenNoReparse(dir); !errors.Is(err, ErrInsecure) {
		t.Errorf("a directory: %v", err)
	}
	link := filepath.Join(dir, "l")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not permitted (%v)", err)
	}
	if f, err := OpenNoReparse(link); !errors.Is(err, ErrInsecure) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("a symlink was followed or not refused as insecure: %v", err)
	}
}

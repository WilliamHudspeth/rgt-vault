//go:build unix

package secfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestTightenAndMkdirAllPrivateUnix(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(root, "a", "b")
	if err := MkdirAllPrivate(leaf); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(root, "a"), leaf} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", d, fi, err)
		}
	}
	if fi, _ := os.Stat(root); fi.Mode().Perm() != 0o755 {
		t.Errorf("existing directory changed: %v", fi.Mode())
	}
	f := filepath.Join(leaf, "x")
	if err := CreateEmpty(f); err != nil {
		t.Fatal(err)
	}
	if err := CreateEmpty(f); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second CreateEmpty: %v", err)
	}
	if err := os.Chmod(f, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := TightenFile(f); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", fi.Mode())
	}
	if err := os.Chmod(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := TightenDir(leaf); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(leaf); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode())
	}
}

//go:build unix

package secfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// RGT-551 review LOW-3: repair-acl and TightenFile follow no symlink.
func TestTightenRefusesSymlinksUnix(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tdir := filepath.Join(dir, "vdir")
	if err := os.Mkdir(tdir, 0o755); err != nil {
		t.Fatal(err)
	}
	link, dlink := filepath.Join(dir, "link"), filepath.Join(dir, "dlink")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tdir, dlink); err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func() error{
		"TightenFile": func() error { return TightenFile(link) },
		"RepairACL":   func() error { return RepairACL(link, true) },
		"TightenDir":  func() error { return TightenDir(dlink) },
		"RepairACL d": func() error { return RepairACL(dlink, false) },
	} {
		if err := fn(); err == nil {
			t.Errorf("%s followed a symlink", name)
		} else if name == "TightenFile" && !errors.Is(err, ErrInsecure) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Errorf("the target's mode was changed through the link: %v", fi.Mode())
	}
	if fi, _ := os.Stat(tdir); fi.Mode().Perm() != 0o755 {
		t.Errorf("the target directory's mode was changed through the link: %v", fi.Mode())
	}
	// and the real file is still tightened
	if err := TightenFile(target); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

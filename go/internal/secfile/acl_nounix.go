//go:build !unix && !windows

package secfile

import (
	"os"
)

func refuseSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return insecure("%s is a symlink: refusing to change the mode of what it points to", path)
	}
	return nil
}

// TightenFile sets mode 0600 on an existing file; a symlink is refused.
func TightenFile(path string) error {
	if err := refuseSymlink(path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// TightenDir sets mode 0700 on an existing directory; a symlink is refused.
func TightenDir(dir string) error {
	if err := refuseSymlink(dir); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// CreateEmpty creates an empty file at path, exclusively.
func CreateEmpty(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// RepairACL sets the owner-only mode.
func RepairACL(path string, _ bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return TightenDir(path)
	}
	return TightenFile(path)
}

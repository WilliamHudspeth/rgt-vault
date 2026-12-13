//go:build unix

package secfile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// chmodNoFollow changes the mode of path to perm unless it is already exactly
// that, through a descriptor opened with O_NOFOLLOW: a symlink is refused
// (ELOOP) instead of its target being changed, and the mode that is checked
// is the mode of the file that is changed.
func chmodNoFollow(path string, dir bool, perm os.FileMode, keep func(os.FileMode) bool) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return insecure("%s is a symlink: refusing to change the mode of what it points to", path)
		}
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() != dir {
		return insecure("%s is not a %s", path, map[bool]string{true: "directory", false: "regular file"}[dir])
	}
	if keep(fi.Mode()) {
		return nil
	}
	if err := f.Chmod(perm); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}

// TightenFile sets mode 0600 on an existing file. Besides the permission
// bits, a setuid/setgid/sticky bit on a secret file is never wanted. A
// symlink is refused, not followed.
func TightenFile(path string) error {
	return chmodNoFollow(path, false, 0o600, func(m os.FileMode) bool {
		return m&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0o600
	})
}

// TightenDir sets mode 0700 on an existing directory. A symlink is refused.
func TightenDir(dir string) error {
	return chmodNoFollow(dir, true, 0o700, func(m os.FileMode) bool { return m.Perm() == 0o700 })
}

// CreateEmpty creates an empty file at path with mode 0600, exclusively (the
// error wraps fs.ErrExist if something is there) and without following a
// symlink.
func CreateEmpty(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// RepairACL sets mode 0600 on a file (0700 on a directory); a symlink is
// refused. The service flag only matters on Windows.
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

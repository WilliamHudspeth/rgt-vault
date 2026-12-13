//go:build !windows

package secfile

import "os"

// TightenFile sets mode 0600 on an existing file. Besides the permission
// bits, a setuid/setgid/sticky bit on a secret file is never wanted.
func TightenFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0o600 {
		return nil
	}
	return os.Chmod(path, 0o600)
}

// TightenDir sets mode 0700 on an existing directory.
func TightenDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode().Perm() == 0o700 {
		return nil
	}
	return os.Chmod(dir, 0o700)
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

// RepairACL sets mode 0600 on a file (0700 on a directory). The service flag
// only matters on Windows.
func RepairACL(path string, _ bool) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return TightenDir(path)
	}
	return TightenFile(path)
}

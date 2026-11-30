//go:build !windows

package servecmd

import "os"

// tightenFile sets mode 0600. Besides the permission bits, a
// setuid/setgid/sticky bit on a secret file is never wanted.
func tightenFile(path string, fi os.FileInfo) error {
	if fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0o600 {
		return nil
	}
	return os.Chmod(path, 0o600)
}

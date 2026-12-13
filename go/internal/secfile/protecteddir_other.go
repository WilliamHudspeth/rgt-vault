//go:build !windows

package secfile

// CheckProtectedDir checks that nobody but the owner (and, on Unix, root) can
// delete or replace what is in dir: on Unix that is [CheckDir] (owner, no
// group/other write bits, on the directory and every ancestor).
func CheckProtectedDir(dir string) error { return CheckDir(dir) }

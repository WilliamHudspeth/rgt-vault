//go:build !windows

package secfile

// CheckProtectedDir checks that nobody but the owner (and, on Unix, root) can
// delete or replace what is in dir: on Unix that is [CheckDir] (owner, no
// group/other write bits, on the directory and every ancestor).
func CheckProtectedDir(dir string) error { return CheckDir(dir) }

// CheckProtectedFile is a no-op off Windows: an existing freeze file asserts
// the freeze whatever its mode, and the directory check (CheckDir) already
// refuses a directory in which another user could delete it.
func CheckProtectedFile(string) error { return nil }

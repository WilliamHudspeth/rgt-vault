//go:build linux

package logging

import "golang.org/x/sys/unix"

// hasExtendedACL reports whether path carries a POSIX access ACL (the xattr
// system.posix_acl_access is present; a plain mode has none).
func hasExtendedACL(path string) bool {
	_, err := unix.Getxattr(path, "system.posix_acl_access", nil)
	return err == nil
}

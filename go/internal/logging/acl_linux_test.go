//go:build linux

package logging

import (
	"encoding/binary"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// posixACLXattr is the xattr value of the ACL u::rwx,u:nobody:rwx,g::r-x,m::rwx,o::r-x
// (what `setfacl -m u:nobody:rwx` stores): a named-user entry the mode bits hide.
func posixACLXattr() []byte {
	b := make([]byte, 4, 4+5*8)
	binary.LittleEndian.PutUint32(b, 2) // POSIX_ACL_XATTR_VERSION
	add := func(tag, perm uint16, id uint32) {
		e := make([]byte, 8)
		binary.LittleEndian.PutUint16(e[0:], tag)
		binary.LittleEndian.PutUint16(e[2:], perm)
		binary.LittleEndian.PutUint32(e[4:], id)
		b = append(b, e...)
	}
	add(0x01, 7, 0xffffffff) // ACL_USER_OBJ
	add(0x02, 7, 65534)      // ACL_USER nobody
	add(0x04, 5, 0xffffffff) // ACL_GROUP_OBJ
	add(0x10, 7, 0xffffffff) // ACL_MASK
	add(0x20, 5, 0xffffffff) // ACL_OTHER
	return b
}

// hasExtendedACL sees a named-user ACL (which the mode bits hide), and a plain
// directory has none. Skipped where the file system takes no ACL xattr.
func TestExtendedACLIsDetected(t *testing.T) {
	dir := safeTempDir(t)
	if hasExtendedACL(dir) {
		t.Fatal("a plain directory reported an ACL")
	}
	if err := unix.Setxattr(dir, "system.posix_acl_access", posixACLXattr(), 0); err != nil {
		t.Skipf("this file system takes no POSIX ACL here: %v", err)
	}
	if !hasExtendedACL(dir) {
		t.Error("a directory with a named-user ACL was not detected")
	}
	if _, _, err := checkLogDir(dir, osDirFS{}, os.Geteuid()); err == nil {
		t.Error("checkLogDir accepted a directory with an ACL")
	}
}

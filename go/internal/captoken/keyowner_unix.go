//go:build unix

package captoken

import (
	"fmt"
	"os"
	"syscall"
)

// checkKeyOwner refuses a key file owned by anyone but the user running the
// process or root (as transport.checkKeyOwner does for TLS keys).
func checkKeyOwner(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if !ownerAllowed(st.Uid, uint32(geteuid())) {
		return fmt.Errorf("owned by uid %d, not by the user running the process (uid %d) or root: chown it", st.Uid, geteuid())
	}
	return nil
}

// geteuid is a test seam.
var geteuid = os.Geteuid

func ownerAllowed(fileUID, euid uint32) bool { return fileUID == euid || fileUID == 0 }

// openKeyNoFollow opens a key file that has already been resolved (no symlink
// is left in the path) without following one that appears at the last
// component in the meantime; O_NONBLOCK so a FIFO cannot hang the open (the
// regular-file check refuses it).
func openKeyNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- operator-supplied key path
}

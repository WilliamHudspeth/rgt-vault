//go:build unix

package vault

import (
	"fmt"
	"os"
	"syscall"
)

// fileIdentity is the device and inode of fi: a rename of another file over the
// path changes it even when size and time happen to match.
func fileIdentity(_ string, fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", uint64(st.Dev), uint64(st.Ino))
	}
	return ""
}

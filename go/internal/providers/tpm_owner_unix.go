//go:build unix

package providers

import (
	"os"
	"syscall"
)

// tpmEUID and tpmFileOwner are the identity helpers of the backup trust check;
// variables so tests can simulate other accounts without root.
var (
	tpmEUID      = os.Geteuid
	tpmFileOwner = func(fi os.FileInfo) (uint32, bool) {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			return st.Uid, true
		}
		return 0, false
	}
)

// fileOwnerOfPath is the owner of path (Lstat), ok false when unknown.
func fileOwnerOfPath(path string) (uint32, bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	return tpmFileOwner(fi)
}

// alignLockOwner: when running as root, give a lock file root just created the
// owner and group of the private blob (and a mode the blob's group can use), so
// that the account that owns the blobs can still take it. No-op for other users.
func alignLockOwner(lockPath, privPath string) {
	if tpmEUID() != 0 {
		return
	}
	li, err := os.Lstat(lockPath)
	if err != nil || !li.Mode().IsRegular() {
		return
	}
	pi, err := os.Stat(privPath)
	if err != nil {
		return
	}
	ls, ok1 := li.Sys().(*syscall.Stat_t)
	ps, ok2 := pi.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return
	}
	if ls.Uid != ps.Uid || ls.Gid != ps.Gid {
		_ = os.Lchown(lockPath, int(ps.Uid), int(ps.Gid))
	}
	if want := (pi.Mode().Perm() & 0o660) | 0o600; li.Mode().Perm() != want {
		_ = os.Chmod(lockPath, want)
	}
}

// backupOwners are the owners (when known) that may own a backup besides the
// running account: the blob directory's and the install record's.
type backupOwners struct {
	dir, rec     uint32
	dirOK, recOK bool
}

// trustedBackupOwner: a backup is restored when this account, the owner of the
// blob directory or the owner of the install record owns it. An owner that cannot
// be determined is never trusted (and never matches root by default). A
// world-writable backup is refused whatever its owner; group-writable ones are
// fine (a hard link of a 0664 blob has the blob's mode).
func trustedBackupOwner(fi os.FileInfo, o backupOwners) bool {
	if fi.Mode().Perm()&0o002 != 0 {
		return false
	}
	uid, ok := tpmFileOwner(fi)
	if !ok {
		return false
	}
	return int(uid) == tpmEUID() || (o.dirOK && uid == o.dir) || (o.recOK && uid == o.rec)
}

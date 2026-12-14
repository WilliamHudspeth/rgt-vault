//go:build unix

package providers

import (
	"os"
	"path/filepath"
	"syscall"
)

// ownersKnowable: file ownership exists on this OS.
const ownersKnowable = true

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
//
// It never acts on a path after looking at it: the lock is opened without following
// a symlink, examined through the descriptor (it must be a regular file) and changed
// with fchown/fchmod, so a lock path swapped for a symlink to another file cannot make
// root change that file.
func alignLockOwner(lockPath, privPath string) {
	if tpmEUID() != 0 {
		return
	}
	pi, err := os.Stat(privPath) // the operator's configured blob path, followed as before; only the lock needs O_NOFOLLOW
	if err != nil || !pi.Mode().IsRegular() {
		return
	}
	ps, ok := pi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	f, err := os.OpenFile(lockPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer f.Close()
	if alignHook != nil {
		alignHook()
	}
	li, err := f.Stat()
	if err != nil || !li.Mode().IsRegular() {
		return
	}
	ls, ok := li.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	if ls.Uid != ps.Uid || ls.Gid != ps.Gid {
		_ = f.Chown(int(ps.Uid), int(ps.Gid))
	}
	if want := (pi.Mode().Perm() & 0o660) | 0o600; li.Mode().Perm() != want {
		_ = f.Chmod(want)
	}
}

// alignHook is a test seam: it runs after the lock was opened and before it is changed.
var alignHook func()

// backupOwners are the owners that may own a backup or a record besides this
// account and root: the blob directory's and (set per destination with `with`) the
// owner of the blob in place. The install record's own owner is NEVER one of them.
type backupOwners struct {
	dir, blob     uint32
	dirOK, blobOK bool
}

// with returns o with the owner of the blob currently at dst.
func (o backupOwners) with(dst string) backupOwners {
	o.blob, o.blobOK = fileOwnerOfPath(dst)
	return o
}

func (o backupOwners) allowed(uid uint32) bool {
	return int(uid) == tpmEUID() || uid == 0 || (o.dirOK && uid == o.dir) || (o.blobOK && uid == o.blob)
}

// backupOwnerSet is the owners known for this provider's blob directory.
func (p *TPMProvider) backupOwnerSet() backupOwners {
	var o backupOwners
	o.dir, o.dirOK = fileOwnerOfPath(filepath.Dir(p.PrivatePath))
	return o
}

// trustedBackupOwner: a backup is restored when it is owned by this account, root,
// the owner of the blob directory or the owner of the blob in place. An owner that
// cannot be determined is never trusted. A world-writable backup is refused whatever
// its owner; group-writable ones are fine (a hard link of a 0664 blob has the blob's
// mode).
func trustedBackupOwner(fi os.FileInfo, o backupOwners) bool {
	if fi.Mode().Perm()&0o002 != 0 {
		return false
	}
	uid, ok := tpmFileOwner(fi)
	return ok && o.allowed(uid)
}

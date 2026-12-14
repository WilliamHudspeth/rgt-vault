//go:build linux

package providers

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const (
	tmpfsMagic = 0x01021994
	ramfsMagic = 0x858458f6
)

// scratchLocksSupported: flock(2) on the scratch lock file is how a sweeper
// tells a live owner from a dead one.
const scratchLocksSupported = true

// openNoFollow makes opening the lock file refuse a symlink.
const openNoFollow = syscall.O_NOFOLLOW

// flockTry takes an exclusive flock without waiting; false when another open
// file description (another process, or another open in this one) holds it.
func flockTry(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, syscall.EWOULDBLOCK):
		return false, nil
	}
	return false, err
}

// platformScratchBaseOK accepts a directory that lives on a tmpfs (or ramfs)
// and that no other user can swap: ours and not group/other writable, or
// world-writable with the sticky bit (/dev/shm).
func platformScratchBaseOK(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a directory")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner")
	}
	if err := checkBaseOwnership(fi.Mode(), int(st.Uid), os.Geteuid()); err != nil {
		return err
	}
	var sfs syscall.Statfs_t
	if err := syscall.Statfs(dir, &sfs); err != nil {
		return err
	}
	if t := uint32(sfs.Type); t != tmpfsMagic && t != ramfsMagic {
		return fmt.Errorf("not a tmpfs (file system type %#x)", t)
	}
	return nil
}

// checkBaseOwnership: a directory others can write to must be sticky (they
// cannot rename or remove ours); a directory they cannot write to must be ours.
func checkBaseOwnership(mode os.FileMode, uid, euid int) error {
	if mode.Perm()&0o022 != 0 {
		if mode&os.ModeSticky == 0 {
			return errors.New("writable by other users and not sticky")
		}
		return nil
	}
	if uid != euid {
		return errors.New("owned by another user")
	}
	return nil
}

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

func checkPrivateMode(fi os.FileInfo) error {
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("scratch directory mode is %v, want 0700", fi.Mode().Perm())
	}
	return nil
}

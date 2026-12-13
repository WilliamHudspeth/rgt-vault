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
	if fi.Mode().Perm()&0o022 != 0 {
		if fi.Mode()&os.ModeSticky == 0 {
			return errors.New("writable by other users and not sticky")
		}
	} else if int(st.Uid) != os.Geteuid() {
		return errors.New("owned by another user")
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

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// processAlive reports whether pid exists (EPERM means it does, as another user's).
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func checkPrivateMode(fi os.FileInfo) error {
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("scratch directory mode is %v, want 0700", fi.Mode().Perm())
	}
	return nil
}

//go:build !windows

package logging

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func openLogFileOS(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	// Only a directory this call creates is forced to 0700. A pre-existing
	// directory (/var/log, a home directory, a shared /tmp) is never chmodded:
	// its mode is the operator's decision, and a root-run daemon must not be
	// able to lock a system directory down by pointing the log path into it.
	_, statErr := os.Lstat(dir)
	created := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("logging: create log directory: %w", err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("logging: stat log directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("logging: log directory must not be a symlink")
	}
	if !dirInfo.IsDir() {
		return nil, errors.New("logging: log parent path is not a directory")
	}
	if created && dirInfo.Mode().Perm() != 0o700 {
		// umask cannot loosen 0700, but be explicit for the final directory.
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("logging: restrict new log directory to 0700: %w", err)
		}
	}

	// Nobody else may be able to pre-create, swap or read the file or replace the
	// directory (checkLogDir; the rules are in its comment). The check is made on
	// paths, so the directory is then opened ONCE, by handle, and must be the very
	// directory that was checked (same device and inode) and still pass the owner
	// and mode rules when asked through the handle; the file is created and opened
	// relative to that handle. A directory swapped in after the check is refused,
	// and one swapped in later cannot redirect the open. Re-run on every Reopen.
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("logging: %w", err)
	}
	resolved, want, err := checkLogDir(absDir, osDirFS{}, os.Geteuid())
	if err != nil {
		return nil, fmt.Errorf("logging: %w", err)
	}
	if testHookAfterDirCheck != nil {
		testHookAfterDirCheck(resolved)
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return nil, fmt.Errorf("logging: open log directory: %w", err)
	}
	defer root.Close()
	if err := checkDirHandle(root, want, os.Geteuid()); err != nil {
		return nil, fmt.Errorf("logging: %w", err)
	}
	base := filepath.Base(path)
	path = filepath.Join(resolved, base)

	// Refuse anything but a regular file BEFORE opening: opening a FIFO for
	// write blocks forever without a reader, and a device node is never a log.
	if li, err := root.Lstat(base); err == nil && !li.Mode().IsRegular() {
		return nil, errors.New("logging: log path must be a regular file")
	}

	f, err := root.OpenFile(base, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("logging: open log file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("logging: stat log file: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("logging: log path must be a regular file")
	}
	if err := checkFileOwner(info, path, os.Geteuid()); err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("logging: tighten log file mode to 0600: %w", err)
		}
	}
	return f, nil
}

// checkFileOwner refuses a file somebody else owns: pre-created by the owner of
// the directory and chmodded back by a root daemon, it would stay readable by
// that owner whatever its mode.
func checkFileOwner(info os.FileInfo, path string, euid int) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("logging: cannot read the owner of %s", path)
	}
	if int(st.Uid) != euid {
		return fmt.Errorf("logging: log file %s is owned by uid %d, not by this process (uid %d): remove it or chown it", path, st.Uid, euid)
	}
	return nil
}

// testHookAfterDirCheck, when set (tests), runs between the directory check and
// the open: the window an attacker would use to swap the directory.
var testHookAfterDirCheck func(resolved string)

// checkDirHandle fstat's the opened directory: it must be the checked one (device
// and inode) and still be owned by euid or root and not group/world-writable.
func checkDirHandle(root *os.Root, want dirID, euid int) error {
	h, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open log directory: %w", err)
	}
	defer h.Close()
	fi, err := h.Stat()
	if err != nil {
		return fmt.Errorf("stat log directory: %w", err)
	}
	uid, _, got, err := ownerOf(fi)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: the log directory was replaced while it was being opened", ErrUnsafeLogDir)
	}
	if (uid != 0 && int(uid) != euid) || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: the log directory changed owner or mode while it was being opened", ErrUnsafeLogDir)
	}
	return nil
}

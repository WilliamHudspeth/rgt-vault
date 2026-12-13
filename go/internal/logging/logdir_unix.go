//go:build !windows

package logging

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrUnsafeLogDir is wrapped by every refusal of a log directory.
var ErrUnsafeLogDir = errors.New("unsafe log directory")

// systemGIDMax: a group below it is a system group (adm, syslog, root, ...);
// /var/log is root:syslog 0775 on Ubuntu and root:root 0775 elsewhere. Only
// root can put somebody in such a group, so a directory writable by it is not
// writable by an unprivileged attacker.
const systemGIDMax = 1000

// dirFS is the part of the file system the directory check looks at (a seam for
// tests that simulate /var/log without being root).
type dirFS interface {
	Lstat(name string) (fs.FileInfo, error)
	EvalSymlinks(name string) (string, error)
}

type osDirFS struct{}

func (osDirFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (osDirFS) EvalSymlinks(name string) (string, error) {
	return filepath.EvalSymlinks(name)
}

func ownerOf(fi fs.FileInfo) (uid, gid uint32, err error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("cannot read the owner")
	}
	return st.Uid, st.Gid, nil
}

// checkLogDir decides whether a log file may live in dir (absolute) and returns
// the resolved directory to open it in. The point is that nobody else can
// pre-create, swap or read the file or replace the directory:
//
//   - the log directory itself is owned by euid or root and is not group- or
//     world-writable (fix: chmod go-w DIR, or chown it to the daemon user);
//   - every parent is owned by euid or root, and is writable by others only
//     if the writer is a system group (gid < 1000, so root controls who is in
//     it: /var/log is root:syslog 0775) or the directory is a root-owned sticky
//     directory (/tmp);
//   - a symlink anywhere on the path is owned by euid or root.
//
// A user's own group-writable directory (umask 002) is refused, with the chmod
// that fixes it, because its group may contain other accounts.
func checkLogDir(dir string, fsys dirFS, euid int) (string, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrUnsafeLogDir}, a...)...)
	}
	trusted := func(uid uint32) bool { return uid == 0 || int(uid) == euid }

	// 1. Symlinks on the path as written.
	cur := string(filepath.Separator)
	for _, comp := range strings.Split(filepath.Clean(dir), string(filepath.Separator)) {
		if comp == "" {
			continue
		}
		cur = filepath.Join(cur, comp)
		fi, err := fsys.Lstat(cur)
		if err != nil {
			return "", fail("%s: %v", cur, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			uid, _, err := ownerOf(fi)
			if err != nil || !trusted(uid) {
				return "", fail("%s is a symlink owned by uid %d, who is neither root nor this process (uid %d): "+
					"another user could point it elsewhere; log below a path without such symlinks", cur, uid, euid)
			}
		}
	}

	resolved, err := fsys.EvalSymlinks(dir)
	if err != nil {
		return "", fail("%s: %v", dir, err)
	}

	// 2. The resolved chain, the directory itself first.
	for d, first := resolved, true; ; first = false {
		fi, err := fsys.Lstat(d)
		if err != nil {
			return "", fail("%s: %v", d, err)
		}
		if !fi.IsDir() {
			return "", fail("%s is not a directory", d)
		}
		uid, gid, err := ownerOf(fi)
		if err != nil {
			return "", fail("%s: %v", d, err)
		}
		perm := fi.Mode().Perm()
		if !trusted(uid) {
			if first {
				return "", fail("log directory %s is owned by uid %d, not by this process (uid %d) or root: chown it to the "+
					"daemon user, or log in a directory it owns (systemd: LogsDirectory=)", d, uid, euid)
			}
			return "", fail("%s, a parent of the log directory, is owned by uid %d, not by this process (uid %d) or root: "+
				"that user could replace the log directory; log below directories only root or the daemon user own", d, uid, euid)
		}
		if first {
			if perm&0o022 != 0 {
				return "", fail("log directory %s is writable by group or other users (mode %04o): they could replace the log "+
					"file; run chmod go-w %s (mode 750 is typical) or use a directory of its own (systemd: LogsDirectory=)", d, perm, d)
			}
		} else if perm&0o022 != 0 {
			world := perm&0o002 != 0
			rootSticky := uid == 0 && fi.Mode()&fs.ModeSticky != 0
			systemGroup := perm&0o002 == 0 && uid == 0 && gid < systemGIDMax
			if !(rootSticky || systemGroup) {
				who := "group"
				if world {
					who = "other users"
				}
				return "", fail("%s, a parent of the log directory, is writable by %s (mode %04o, gid %d) and is not a system "+
					"directory such as /var/log: another user could replace the log directory; put the log below a directory "+
					"only root or the daemon user can write (systemd: LogsDirectory= gives /var/log/<name>)", d, who, perm, gid)
			}
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return resolved, nil
}

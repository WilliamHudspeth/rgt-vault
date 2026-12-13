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

// systemLogDir is the one system directory that may be group-writable and still
// hold the log directory: /var/log is root:syslog 0775 on Ubuntu and root:root
// 0775 elsewhere, and rsyslog needs it that way. It is an exact path, not "any
// group below gid 1000": ordinary users belong to adm, cdrom, sudo, dip, video,
// plugdev, lxd, docker, render (and macOS staff/admin), so a system group is
// not a trust boundary.
const systemLogDir = "/var/log"

// dirFS is the part of the file system the directory check looks at (a seam for
// tests that simulate /var/log, an ACL or a symlink without being root).
type dirFS interface {
	Lstat(name string) (fs.FileInfo, error)
	Readlink(name string) (string, error)
	// HasACL reports whether name carries an extended POSIX ACL (Linux only;
	// other systems report false). The mode bits of such a directory do not show
	// who can write to it.
	HasACL(name string) bool
}

type osDirFS struct{}

func (osDirFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (osDirFS) Readlink(name string) (string, error)   { return os.Readlink(name) }
func (osDirFS) HasACL(name string) bool                { return hasExtendedACL(name) }

// dirID identifies a directory (device and inode) so that the directory that was
// checked can be told from one swapped in afterwards.
type dirID struct{ dev, ino uint64 }

func ownerOf(fi fs.FileInfo) (uid, gid uint32, id dirID, err error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, dirID{}, errors.New("cannot read the owner")
	}
	return st.Uid, st.Gid, dirID{uint64(st.Dev), uint64(st.Ino)}, nil
}

const maxSymlinks = 40

// checkLogDir decides whether a log file may live in dir (absolute) and returns
// the resolved directory and its identity. The point is that nobody else can
// pre-create, swap or read the file or replace the directory:
//
//   - the path is resolved one component at a time, and every symlink met on the
//     way (in the path as written or in a link's target) is owned by euid or root;
//   - the log directory itself is owned by euid or root and is not group- or
//     world-writable (fix: chmod go-w DIR, or chown it to the daemon user);
//   - every parent is owned by euid or root and is not group- or
//     world-writable, with two exceptions: a root-owned sticky directory (/tmp),
//     and, for the IMMEDIATE parent of the log directory only, exactly
//     /var/log (root-owned, root or a system group below gid 1000, not
//     world-writable). That group is NOT a trust boundary (ordinary users are
//     members of adm, plugdev, ...): its members can rename the log directory
//     away or put another in its place, so logging stops at the next reopen (the
//     directory handle check refuses the stranger's directory), but they cannot
//     read the log or write to the daemon's directory;
//   - none of these directories carries an extended ACL (Linux), because an ACL
//     grants write access the mode bits do not show.
//
// The caller must open the directory by handle and compare its identity (see
// openLogFileOS), or the check and the open are two separate path lookups.
func checkLogDir(dir string, fsys dirFS, euid int) (string, dirID, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrUnsafeLogDir}, a...)...)
	}
	trusted := func(uid uint32) bool { return uid == 0 || int(uid) == euid }

	// 1. Resolve component by component, checking every symlink crossed.
	resolved := string(filepath.Separator)
	comps := strings.Split(filepath.Clean(dir), string(filepath.Separator))
	for links := 0; len(comps) > 0; {
		c := comps[0]
		comps = comps[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, c)
		fi, err := fsys.Lstat(next)
		if err != nil {
			return "", dirID{}, fail("%s: %v", next, err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if links++; links > maxSymlinks {
			return "", dirID{}, fail("%s: too many symbolic links", dir)
		}
		uid, _, _, err := ownerOf(fi)
		if err != nil || !trusted(uid) {
			return "", dirID{}, fail("%s is a symlink owned by uid %d, who is neither root nor this process (uid %d): "+
				"that user could point it elsewhere; log below a path without such symlinks", next, uid, euid)
		}
		target, err := fsys.Readlink(next)
		if err != nil {
			return "", dirID{}, fail("%s: %v", next, err)
		}
		if filepath.IsAbs(target) {
			resolved = string(filepath.Separator)
		}
		comps = append(strings.Split(filepath.Clean(target), string(filepath.Separator)), comps...)
	}

	// 2. The resolved chain, the log directory first.
	var id dirID
	for d, depth := resolved, 0; ; depth++ {
		fi, err := fsys.Lstat(d)
		if err != nil {
			return "", dirID{}, fail("%s: %v", d, err)
		}
		if !fi.IsDir() {
			return "", dirID{}, fail("%s is not a directory", d)
		}
		uid, gid, did, err := ownerOf(fi)
		if err != nil {
			return "", dirID{}, fail("%s: %v", d, err)
		}
		if depth == 0 {
			id = did
		}
		perm := fi.Mode().Perm()
		if !trusted(uid) {
			if depth == 0 {
				return "", dirID{}, fail("log directory %s is owned by uid %d, not by this process (uid %d) or root: chown it to the "+
					"daemon user, or log in a directory it owns (systemd: LogsDirectory=)", d, uid, euid)
			}
			return "", dirID{}, fail("%s, a parent of the log directory, is owned by uid %d, not by this process (uid %d) or root: "+
				"that user could replace the log directory; log below directories only root or the daemon user own", d, uid, euid)
		}
		if fsys.HasACL(d) {
			return "", dirID{}, fail("%s has an extended ACL (see getfacl): an ACL can let other users write there although its mode "+
				"does not show it; remove it (setfacl -b) or log in a directory without one (systemd: LogsDirectory=)", d)
		}
		switch {
		case perm&0o022 == 0:
		case depth == 0:
			return "", dirID{}, fail("log directory %s is writable by group or other users (mode %04o): they could replace the log "+
				"file; run chmod go-w %s (mode 750 is typical) or use a directory of its own (systemd: LogsDirectory=)", d, perm, d)
		case uid == 0 && fi.Mode()&fs.ModeSticky != 0:
			// root-owned sticky directory such as /tmp: others cannot rename or remove entries they do not own
		case depth == 1 && uid == 0 && gid < 1000 && perm&0o002 == 0 && d == systemLogDir:
			// the immediate parent is /var/log
		default:
			who := "group"
			if perm&0o002 != 0 {
				who = "other users"
			}
			return "", dirID{}, fail("%s, a parent of the log directory, is writable by %s (mode %04o) and is not /var/log: they could "+
				"replace the log directory; put the log below a directory only root or the daemon user can write "+
				"(systemd: LogsDirectory= gives /var/log/<name>)", d, who, perm)
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return resolved, id, nil
}

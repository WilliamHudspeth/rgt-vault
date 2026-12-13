//go:build !windows

package logging

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeNode is one entry of a simulated file system.
type fakeNode struct {
	uid, gid uint32
	mode     fs.FileMode // permission bits | fs.ModeSticky | fs.ModeSymlink
	target   string      // for a symlink
	acl      bool        // carries an extended POSIX ACL
}

type fakeFS map[string]fakeNode

type fakeFileInfo struct {
	name string
	n    fakeNode
}

func (f fakeFileInfo) Name() string { return f.name }
func (f fakeFileInfo) Size() int64  { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode {
	if f.n.mode&fs.ModeSymlink != 0 {
		return f.n.mode
	}
	return f.n.mode | fs.ModeDir
}
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.n.mode&fs.ModeSymlink == 0 }
func (f fakeFileInfo) Sys() any {
	return &syscall.Stat_t{Uid: f.n.uid, Gid: f.n.gid, Dev: 1, Ino: uint64(len(f.name)) + 100}
}

func (m fakeFS) Lstat(name string) (fs.FileInfo, error) {
	n, ok := m[name]
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return fakeFileInfo{filepath.Base(name), n}, nil
}

func (m fakeFS) Readlink(name string) (string, error) {
	n, ok := m[name]
	if !ok || n.mode&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return n.target, nil
}

func (m fakeFS) HasACL(name string) bool { return m[name].acl }

const (
	daemon  = 998  // the rgtvault service user
	syslogG = 110  // group syslog
	userGID = 1000 // an ordinary user's private group
)

// ubuntu is the layout the shipped unit produces: /var/log is root:syslog 0775
// (group-writable, NOT sticky), LogsDirectory= creates /var/log/rgt-vault
// owned by the service user, mode 0750.
func ubuntu() fakeFS {
	return fakeFS{
		"/":                  {0, 0, 0o755, "", false},
		"/var":               {0, 0, 0o755, "", false},
		"/var/log":           {0, syslogG, 0o775, "", false},
		"/var/log/rgt-vault": {daemon, daemon, 0o750, "", false},
		"/tmp":               {0, 0, 0o777 | fs.ModeSticky, "", false},
		"/home":              {0, 0, 0o755, "", false},
		"/home/will":         {1000, userGID, 0o755, "", false},
	}
}

// The shipped path passes: /var/log/rgt-vault under LogsDirectory=, although
// /var/log is group-writable (RGT-512 review).
func TestShippedLogsDirectoryPasses(t *testing.T) {
	got, _, err := checkLogDir("/var/log/rgt-vault", ubuntu(), daemon)
	if err != nil || got != "/var/log/rgt-vault" {
		t.Fatalf("the shipped log directory was refused: %q, %v", got, err)
	}
	// A root daemon, and /var/log owned by root:root 0775 (other distributions).
	m := ubuntu()
	m["/var/log"] = fakeNode{0, 0, 0o775, "", false}
	m["/var/log/rgt-vault"] = fakeNode{0, 0, 0o750, "", false}
	if _, _, err := checkLogDir("/var/log/rgt-vault", m, 0); err != nil {
		t.Errorf("root daemon: %v", err)
	}
	// /tmp-style world-writable root-owned sticky parent.
	m = ubuntu()
	m["/tmp/x"] = fakeNode{daemon, daemon, 0o700, "", false}
	if _, _, err := checkLogDir("/tmp/x", m, daemon); err != nil {
		t.Errorf("sticky /tmp parent: %v", err)
	}
}

// The attacker cases stay refused, with wording about the LOG directory (no
// "secret file" / "key") and a fix that is the operator's own directory.
func TestUnsafeLogDirectoriesAreRefused(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(fakeFS)
		want   string
	}{
		{"log dir owned by another user", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{1234, 1234, 0o750, "", false} }, "is owned by uid 1234"},
		{"log dir group-writable", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{daemon, daemon, 0o770, "", false} }, "chmod go-w /var/log/rgt-vault"},
		{"log dir world-writable", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{daemon, daemon, 0o777, "", false} }, "chmod go-w"},
		{"parent owned by another user", func(m fakeFS) { m["/var/log"] = fakeNode{1234, syslogG, 0o755, "", false} }, "a parent of the log directory, is owned by uid 1234"},
		{"parent world-writable, not sticky", func(m fakeFS) { m["/var/log"] = fakeNode{0, 0, 0o777, "", false} }, "writable by other users"},
		{"parent sticky but owned by a user", func(m fakeFS) { m["/var/log"] = fakeNode{1234, 1234, 0o777 | fs.ModeSticky, "", false} }, "owned by uid 1234"},
		{"parent group-writable by a user group", func(m fakeFS) { m["/var/log"] = fakeNode{0, userGID, 0o775, "", false} }, "writable by group"},
		{"parent owned by the daemon but group-writable", func(m fakeFS) { m["/var/log"] = fakeNode{daemon, userGID, 0o775, "", false} }, "writable by group"},
		{"ACL on the log directory", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{daemon, daemon, 0o750, "", true} }, "extended ACL"},
		{"ACL on a parent", func(m fakeFS) { m["/var/log"] = fakeNode{0, 0, 0o755, "", true} }, "extended ACL"},
		{"user-owned symlink in the path", func(m fakeFS) {
			m["/var/log"] = fakeNode{1234, 1234, fs.ModeSymlink | 0o777, "/home/will", false}
		}, "symlink owned by uid 1234"},
	}
	for _, c := range cases {
		m := ubuntu()
		c.mutate(m)
		_, _, err := checkLogDir("/var/log/rgt-vault", m, daemon)
		if err == nil || !errors.Is(err, ErrUnsafeLogDir) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to contain %q", c.name, err, c.want)
			continue
		}
		for _, bad := range []string{"secret file", "the key", "chmod go-w /var/log\n"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%s: wording %q in %v", c.name, bad, err)
			}
		}
		if strings.Contains(c.name, "parent") && strings.Contains(err.Error(), "chmod") {
			t.Errorf("%s: advises chmod of a parent (it would break the system): %v", c.name, err)
		}
	}
}

// A root-owned symlink (macOS /var -> /private/var, a symlinked /var/log) is
// followed and the RESOLVED chain is what is checked and used.
func TestRootOwnedSymlinkIsFollowed(t *testing.T) {
	m := ubuntu()
	m["/srv"] = fakeNode{0, 0, 0o755, "", false}
	m["/srv/log"] = fakeNode{0, 0, 0o755, "", false}
	m["/srv/log/rgt-vault"] = fakeNode{daemon, daemon, 0o750, "", false}
	m["/var/log"] = fakeNode{0, 0, fs.ModeSymlink | 0o777, "/srv/log", false}
	got, _, err := checkLogDir("/var/log/rgt-vault", m, daemon)
	if err != nil || got != "/srv/log/rgt-vault" {
		t.Errorf("got %q, %v", got, err)
	}
}

// The real file system, with the user's own 0700 directory.
func TestRealOwnDirectoryPasses(t *testing.T) {
	dir := safeTempDir(t)
	got, _, err := checkLogDir(dir, osDirFS{}, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := filepath.EvalSymlinks(dir); got != want {
		t.Errorf("resolved %q, want %q", got, want)
	}
}

// On a real host: a root-owned directory below /var/log passes although /var/log
// itself is group-writable (root:syslog 0775 on Ubuntu).
func TestRealVarLogSubdirectoryPasses(t *testing.T) {
	fi, err := os.Lstat("/var/log/apt")
	if err != nil || !fi.IsDir() {
		t.Skip("no /var/log/apt on this host")
	}
	if _, _, err := checkLogDir("/var/log/apt", osDirFS{}, os.Geteuid()); err != nil {
		t.Errorf("/var/log/apt refused: %v", err)
	}
}

// The group-writable exception is exactly the IMMEDIATE parent /var/log: the
// same shape (root:group 0775) anywhere else, or one level up, is refused. A
// "system" group is not a boundary: plugdev, adm, docker, macOS staff hold normal
// users (RGT-512 review MED-1).
func TestGroupWritableParentOnlyForVarLog(t *testing.T) {
	m := ubuntu()
	m["/opt"] = fakeNode{0, 0, 0o755, "", false}
	m["/opt/grp"] = fakeNode{0, 46, 0o775, "", false}
	m["/opt/grp/rgtlog"] = fakeNode{daemon, daemon, 0o750, "", false}
	if _, _, err := checkLogDir("/opt/grp/rgtlog", m, daemon); err == nil {
		t.Error("root:plugdev 0775 immediate parent accepted")
	}
	// /var/log as a GRANDPARENT: /var/log/sub/rgtlog with sub root:adm 0775.
	m = ubuntu()
	m["/var/log/sub"] = fakeNode{0, 4, 0o775, "", false}
	m["/var/log/sub/rgtlog"] = fakeNode{daemon, daemon, 0o750, "", false}
	if _, _, err := checkLogDir("/var/log/sub/rgtlog", m, daemon); err == nil {
		t.Error("a group-writable directory below /var/log accepted as the parent")
	}
	m = ubuntu()
	m["/var/log/sub"] = fakeNode{0, 0, 0o755, "", false}
	m["/var/log/sub/rgtlog"] = fakeNode{daemon, daemon, 0o750, "", false}
	if _, _, err := checkLogDir("/var/log/sub/rgtlog", m, daemon); err == nil {
		t.Error("/var/log accepted as a non-immediate group-writable parent")
	}
}

// Symlinks met WHILE resolving (a link's target crosses another link) are checked
// too, not only those in the path as written (review LOW-1).
func TestSymlinkMetWhileResolvingIsChecked(t *testing.T) {
	m := ubuntu()
	m["/srv"] = fakeNode{0, 0, 0o755, "", false}
	m["/home/will/lnk"] = fakeNode{1000, userGID, fs.ModeSymlink | 0o777, "/srv/data", false} // will's link
	m["/srv/data"] = fakeNode{0, 0, 0o755, "", false}
	m["/srv/data/rgtlog"] = fakeNode{daemon, daemon, 0o750, "", false}
	m["/srv/link"] = fakeNode{0, 0, fs.ModeSymlink | 0o777, "/home/will/lnk", false} // root's link -> will's link
	if _, _, err := checkLogDir("/srv/link/rgtlog", m, daemon); err == nil || !strings.Contains(err.Error(), "symlink owned by uid 1000") {
		t.Errorf("a user-owned symlink reached through a root-owned one was accepted: %v", err)
	}
	// The same chain with root-owned links is fine and resolves to the real directory.
	m["/home/will/lnk"] = fakeNode{0, 0, fs.ModeSymlink | 0o777, "/srv/data", false}
	got, _, err := checkLogDir("/srv/link/rgtlog", m, daemon)
	if err != nil || got != "/srv/data/rgtlog" {
		t.Errorf("got %q, %v", got, err)
	}
}

// ---- the real file system: the check and the open are one decision -----------

// A directory swapped in between the check and the open is refused (it is not the
// directory that was checked), whoever owns it.
func TestDirectorySwappedAfterTheCheckIsRefused(t *testing.T) {
	base := safeTempDir(t)
	dir := filepath.Join(base, "logs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	testHookAfterDirCheck = func(resolved string) {
		// the attacker's move: the checked directory goes away, another takes its place
		if err := os.Rename(resolved, resolved+".stolen"); err != nil {
			t.Error(err)
			return
		}
		if err := os.Mkdir(resolved, 0o700); err != nil {
			t.Error(err)
		}
	}
	defer func() { testHookAfterDirCheck = nil }()
	fw, err := OpenFileWriter(filepath.Join(dir, "rgt.log"))
	if err == nil {
		fw.Close()
		t.Fatal("the log file was opened inside a directory swapped in after the check")
	}
	if !errors.Is(err, ErrUnsafeLogDir) || !strings.Contains(err.Error(), "replaced") {
		t.Errorf("err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "rgt.log")); serr == nil {
		t.Error("a log file was created in the swapped-in directory")
	}
}

// A symlink swapped in for the checked directory is refused as well.
func TestDirectoryReplacedBySymlinkAfterTheCheckIsRefused(t *testing.T) {
	base := safeTempDir(t)
	dir := filepath.Join(base, "logs")
	elsewhere := filepath.Join(base, "elsewhere")
	for _, d := range []string{dir, elsewhere} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testHookAfterDirCheck = func(resolved string) {
		_ = os.Rename(resolved, resolved+".moved")
		_ = os.Symlink(elsewhere, resolved)
	}
	defer func() { testHookAfterDirCheck = nil }()
	if fw, err := OpenFileWriter(filepath.Join(dir, "rgt.log")); err == nil {
		fw.Close()
		t.Fatal("opened through a symlink swapped in after the check")
	}
	if _, serr := os.Stat(filepath.Join(elsewhere, "rgt.log")); serr == nil {
		t.Error("a log file was created through the swapped-in symlink")
	}
}

// Under a real rename race the file never ends up in a directory other than the
// one that was checked: every successful open is in an inode that was a checked
// directory at the time (here: one of two directories this test owns), and no
// open succeeds in the attacker's third directory.
func TestRenameRaceNeverOpensInAnUncheckedDirectory(t *testing.T) {
	base := safeTempDir(t)
	dir := filepath.Join(base, "logs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var swaps int
	testHookAfterDirCheck = func(resolved string) {
		swaps++
		_ = os.Rename(resolved, resolved+".old")
		_ = os.Mkdir(resolved, 0o700)
		defer func() { _ = os.RemoveAll(resolved + ".old") }()
	}
	defer func() { testHookAfterDirCheck = nil }()
	opened := 0
	for i := 0; i < 50; i++ {
		fw, err := OpenFileWriter(filepath.Join(dir, "rgt.log"))
		if err == nil {
			opened++
			fw.Close()
		}
	}
	if opened != 0 || swaps != 50 {
		t.Errorf("%d of %d opens succeeded across a swap", opened, swaps)
	}
}

// A root daemon must never chmod through a symlink an attacker planted while the
// log directory was being created (RGT-512 review): there is no chmod by path
// any more. The swap happens right after MkdirAll; the target keeps its mode.
func TestNoChmodThroughASymlinkPlantedAfterMkdir(t *testing.T) {
	base := safeTempDir(t)
	victim := filepath.Join(base, "victim")
	if err := os.Mkdir(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "newlogs") // does not exist: created by the open
	testHookAfterMkdir = func(d string) {
		_ = os.Remove(d)
		_ = os.Symlink(victim, d)
	}
	defer func() { testHookAfterMkdir = nil }()
	if fw, err := OpenFileWriter(filepath.Join(dir, "rgt.log")); err == nil {
		fw.Close()
		t.Fatal("opened a log file through a planted symlink")
	}
	fi, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Errorf("the symlink target was chmodded to %04o", fi.Mode().Perm())
	}
}

// A missing log directory is created 0700 whatever the umask.
func TestNewLogDirectoryIsCreated0700(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	base := safeTempDir(t)
	dir := filepath.Join(base, "a", "b")
	fw, err := OpenFileWriter(filepath.Join(dir, "rgt.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v, want 0700", d, fi.Mode().Perm(), err)
		}
	}
}

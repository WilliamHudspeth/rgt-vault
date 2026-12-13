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
func (f fakeFileInfo) Sys() any           { return &syscall.Stat_t{Uid: f.n.uid, Gid: f.n.gid} }

func (m fakeFS) Lstat(name string) (fs.FileInfo, error) {
	n, ok := m[name]
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return fakeFileInfo{filepath.Base(name), n}, nil
}

func (m fakeFS) EvalSymlinks(name string) (string, error) {
	parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
	cur := "/"
	for i, p := range parts {
		cur = filepath.Join(cur, p)
		n, ok := m[cur]
		if !ok {
			return "", &fs.PathError{Op: "eval", Path: cur, Err: fs.ErrNotExist}
		}
		if n.mode&fs.ModeSymlink != 0 {
			return m.EvalSymlinks(filepath.Join(append([]string{n.target}, parts[i+1:]...)...))
		}
	}
	return cur, nil
}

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
		"/":                  {0, 0, 0o755, ""},
		"/var":               {0, 0, 0o755, ""},
		"/var/log":           {0, syslogG, 0o775, ""},
		"/var/log/rgt-vault": {daemon, daemon, 0o750, ""},
		"/tmp":               {0, 0, 0o777 | fs.ModeSticky, ""},
		"/home":              {0, 0, 0o755, ""},
		"/home/will":         {1000, userGID, 0o755, ""},
	}
}

// The shipped path passes: /var/log/rgt-vault under LogsDirectory=, although
// /var/log is group-writable (RGT-512 review).
func TestShippedLogsDirectoryPasses(t *testing.T) {
	got, err := checkLogDir("/var/log/rgt-vault", ubuntu(), daemon)
	if err != nil || got != "/var/log/rgt-vault" {
		t.Fatalf("the shipped log directory was refused: %q, %v", got, err)
	}
	// A root daemon, and /var/log owned by root:root 0775 (other distributions).
	m := ubuntu()
	m["/var/log"] = fakeNode{0, 0, 0o775, ""}
	m["/var/log/rgt-vault"] = fakeNode{0, 0, 0o750, ""}
	if _, err := checkLogDir("/var/log/rgt-vault", m, 0); err != nil {
		t.Errorf("root daemon: %v", err)
	}
	// /tmp-style world-writable root-owned sticky parent.
	m = ubuntu()
	m["/tmp/x"] = fakeNode{daemon, daemon, 0o700, ""}
	if _, err := checkLogDir("/tmp/x", m, daemon); err != nil {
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
		{"log dir owned by another user", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{1234, 1234, 0o750, ""} }, "is owned by uid 1234"},
		{"log dir group-writable", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{daemon, daemon, 0o770, ""} }, "chmod go-w /var/log/rgt-vault"},
		{"log dir world-writable", func(m fakeFS) { m["/var/log/rgt-vault"] = fakeNode{daemon, daemon, 0o777, ""} }, "chmod go-w"},
		{"parent owned by another user", func(m fakeFS) { m["/var/log"] = fakeNode{1234, syslogG, 0o755, ""} }, "a parent of the log directory, is owned by uid 1234"},
		{"parent world-writable, not sticky", func(m fakeFS) { m["/var/log"] = fakeNode{0, 0, 0o777, ""} }, "writable by other users"},
		{"parent sticky but owned by a user", func(m fakeFS) { m["/var/log"] = fakeNode{1234, 1234, 0o777 | fs.ModeSticky, ""} }, "owned by uid 1234"},
		{"parent group-writable by a user group", func(m fakeFS) { m["/var/log"] = fakeNode{0, userGID, 0o775, ""} }, "writable by group"},
		{"parent owned by the daemon but group-writable", func(m fakeFS) { m["/var/log"] = fakeNode{daemon, userGID, 0o775, ""} }, "writable by group"},
		{"user-owned symlink in the path", func(m fakeFS) {
			m["/var/log"] = fakeNode{1234, 1234, fs.ModeSymlink | 0o777, "/home/will"}
		}, "symlink owned by uid 1234"},
	}
	for _, c := range cases {
		m := ubuntu()
		c.mutate(m)
		_, err := checkLogDir("/var/log/rgt-vault", m, daemon)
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
	m["/srv"] = fakeNode{0, 0, 0o755, ""}
	m["/srv/log"] = fakeNode{0, syslogG, 0o775, ""}
	m["/srv/log/rgt-vault"] = fakeNode{daemon, daemon, 0o750, ""}
	m["/var/log"] = fakeNode{0, 0, fs.ModeSymlink | 0o777, "/srv/log"}
	got, err := checkLogDir("/var/log/rgt-vault", m, daemon)
	if err != nil || got != "/srv/log/rgt-vault" {
		t.Errorf("got %q, %v", got, err)
	}
}

// The real file system, with the user's own 0700 directory.
func TestRealOwnDirectoryPasses(t *testing.T) {
	dir := safeTempDir(t)
	got, err := checkLogDir(dir, osDirFS{}, os.Geteuid())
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
	if _, err := checkLogDir("/var/log/apt", osDirFS{}, os.Geteuid()); err != nil {
		t.Errorf("/var/log/apt refused: %v", err)
	}
}

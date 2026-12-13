//go:build unix

package logging

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeInfo struct{ st *syscall.Stat_t }

func (fakeInfo) Name() string       { return "x" }
func (fakeInfo) Size() int64        { return 0 }
func (fakeInfo) Mode() fs.FileMode  { return 0o600 }
func (fakeInfo) ModTime() time.Time { return time.Time{} }
func (fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any         { return f.st }

// A log file owned by another user is refused (RGT-512 review M2).
func TestLogFileOwnedBySomeoneElseIsRefused(t *testing.T) {
	me := os.Geteuid()
	if err := checkFileOwner(fakeInfo{&syscall.Stat_t{Uid: uint32(me)}}, "p", me); err != nil {
		t.Errorf("own file refused: %v", err)
	}
	err := checkFileOwner(fakeInfo{&syscall.Stat_t{Uid: uint32(me + 1)}}, "p", me)
	if err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Errorf("foreign file accepted: %v", err)
	}
	if err := checkFileOwner(nonStat{}, "p", me); err == nil {
		t.Error("unknown owner accepted")
	}
}

type nonStat struct{ fakeInfo }

func (nonStat) Sys() any { return nil }

// A group- or world-writable log directory is refused on open AND on reopen,
// and the error names the fix.
func TestLogDirectoryMustNotBeWritableByOthers(t *testing.T) {
	dir := safeTempDir(t)
	path := filepath.Join(dir, "x.log")
	fw, err := OpenFileWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := fw.Reopen(); err == nil || !strings.Contains(err.Error(), "chmod") {
		t.Errorf("Reopen in a world-writable directory: %v", err)
	}
	if _, err := OpenFileWriter(filepath.Join(dir, "y.log")); err == nil || !strings.Contains(err.Error(), "chmod") {
		t.Errorf("open in a world-writable directory: %v", err)
	}
}

// A symlinked ancestor is resolved and the RESOLVED chain is what is checked and
// opened: the file lands in the real directory.
func TestLogPathThroughSymlinkedAncestorUsesResolvedDirectory(t *testing.T) {
	base := safeTempDir(t)
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	// link/sub is a directory reached through a symlink.
	if err := os.Mkdir(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	fw, err := OpenFileWriter(filepath.Join(link, "sub", "a.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if _, err := os.Stat(filepath.Join(real, "sub", "a.log")); err != nil {
		t.Errorf("file not in the resolved directory: %v", err)
	}
}

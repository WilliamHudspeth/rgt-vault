//go:build windows

package logging

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// RGT-550: a new log file (and the directory made for it) is owner-only; an
// existing log file with the folder's inherited ACL is restricted, and
// Reopen (log rotation) makes the new file owner-only too.
func TestLogFileOwnerOnlyWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "serve.log")
	fw, err := OpenFileWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if _, err := fw.Write([]byte("line\n")); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnlyDir(t, dir)
	winacltest.AssertOwnerOnly(t, path)

	// SIGHUP: Reopen (Windows has no rename of an open log, so no rotation
	// here) keeps the file owner-only.
	if err := fw.Reopen(); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, path)
}

func TestLogFileExistingLooseFileIsRestricted(t *testing.T) {
	dir := t.TempDir() // not made by us: its ACL is left alone
	path := filepath.Join(dir, "serve.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil { // inherits the folder's ACL
		t.Fatal(err)
	}
	winacltest.Loosen(t, path)
	fw, err := OpenFileWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	winacltest.AssertOwnerOnly(t, path)
}

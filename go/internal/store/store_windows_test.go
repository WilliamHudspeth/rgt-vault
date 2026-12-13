//go:build windows

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// RGT-550: vault.db and SQLite's lazily made -wal and -shm are owner-only
// (protected owner+SYSTEM DACL), in a new directory (inherited from the
// protected directory) and in an existing one (tightened after the open).
func TestStoreFilesOwnerOnlyNewDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	db := filepath.Join(dir, "vault.db")
	s, err := Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	winacltest.AssertOwnerOnlyDir(t, dir)
	winacltest.AssertOwnerOnly(t, db)
	for _, f := range []string{db + "-wal", db + "-shm"} {
		winacltest.AssertOwnerOnly(t, f)
	}
	// A file made in the directory after Open (what SQLite does for a -wal it
	// recreates after a checkpoint) inherits owner-only access.
	later := filepath.Join(dir, "later.db-wal")
	if err := os.WriteFile(later, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertInheritedOwnerOnly(t, later)
}

func TestStoreFilesOwnerOnlyExistingDir(t *testing.T) {
	dir := t.TempDir() // made by the test, with the folder's inherited ACL: left alone
	db := filepath.Join(dir, "vault.db")
	s, err := Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, db)
	winacltest.AssertOwnerOnly(t, db+"-wal")
	winacltest.AssertOwnerOnly(t, db+"-shm")
	s.Close()

	// A database from an older version has the folder's ACL; the next open
	// restricts it.
	winacltest.Loosen(t, db)
	s, err = Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	winacltest.AssertOwnerOnly(t, db)
	winacltest.AssertOwnerOnly(t, db+"-wal")
	winacltest.AssertOwnerOnly(t, db+"-shm")
}

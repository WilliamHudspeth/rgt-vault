package providers

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

func orphanFile(t *testing.T, dir, name string, age time.Duration) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("leftover\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(p, when, when); err != nil {
		t.Fatal(err)
	}
	return p
}

// RGT-562: temp files left by a kill -9 in ReplaceSecret are removed on open,
// under the key lock, only when old enough, ours and regular.
func TestCleanOrphans(t *testing.T) {
	dir := secureDir(t)
	key := filepath.Join(dir, "master.key")
	if _, err := writeNewKey(key); err != nil {
		t.Fatal(err)
	}
	pv, err := NewFileProvider(FileOptions{Path: key, Warn: func(string) {}, Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	p := pv.(*FileProvider)

	dead1 := orphanFile(t, dir, ".master.key.tmp-0123456789abcdef", time.Minute)
	dead2 := orphanFile(t, dir, ".master.key.prev.vault-id.tmp-fedcba9876543210", time.Minute)
	live := orphanFile(t, dir, ".master.key.tmp-aaaaaaaaaaaaaaaa", -time.Hour) // newer than the lock
	other1 := orphanFile(t, dir, ".other.key.tmp-0123456789abcdef", time.Minute)
	other2 := orphanFile(t, dir, "master.key.tmp-0123456789abcdef", time.Minute)
	other3 := orphanFile(t, dir, ".master.key.vault-id", time.Minute)
	bare := orphanFile(t, dir, ".master.key.tmp-", time.Minute)
	var link string
	if runtime.GOOS != "windows" {
		link = filepath.Join(dir, ".master.key.tmp-symlinkxxxxxxxx")
		if err := os.Symlink(other1, link); err != nil {
			t.Fatal(err)
		}
	}

	// A rotation holding the lock (its temp files are live): nothing is removed.
	unlock, err := secfile.TryLock(LockPath(key), 0)
	if err != nil {
		t.Fatal(err)
	}
	if n := p.CleanOrphans(); n != 0 {
		t.Fatalf("cleaned %d files while the key lock was held", n)
	}
	unlock()
	for _, f := range []string{dead1, dead2} {
		if _, err := os.Lstat(f); err != nil {
			t.Fatalf("%s removed while the lock was held", f)
		}
	}

	if n := p.CleanOrphans(); n != 2 {
		t.Fatalf("cleaned %d files, want 2", n)
	}
	for _, f := range []string{dead1, dead2} {
		if _, err := os.Lstat(f); !os.IsNotExist(err) {
			t.Errorf("%s survived", f)
		}
	}
	keep := []string{live, other1, other2, other3, bare, key}
	if link != "" {
		keep = append(keep, link)
	}
	for _, f := range keep {
		if _, err := os.Lstat(f); err != nil {
			t.Errorf("%s was removed: %v", f, err)
		}
	}
}

// Nothing to do, and nothing created, without a key file.
func TestCleanOrphansWithoutKey(t *testing.T) {
	dir := secureDir(t)
	pv, _ := NewFileProvider(FileOptions{Path: filepath.Join(dir, "absent", "master.key"), Warn: func(string) {}, Getenv: func(string) string { return "" }})
	if n := pv.(*FileProvider).CleanOrphans(); n != 0 {
		t.Fatal(n)
	}
	if _, err := os.Stat(filepath.Join(dir, "absent")); !os.IsNotExist(err) {
		t.Fatal("CleanOrphans created the key directory")
	}
}

package vault

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFileSignatureIsStableAndNoticesChanges(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "keychain.json")
	if got := fileSignature(p); got != "-" {
		t.Fatalf("missing file: %q", got)
	}
	if err := os.WriteFile(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, b := fileSignature(p), fileSignature(p)
	if a != b || a == "-" {
		t.Fatalf("an unchanged file must have a stable signature: %q vs %q", a, b)
	}
	// Rewritten in place with other content and size.
	if err := os.WriteFile(p, []byte("three"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := fileSignature(p)
	if c == a {
		t.Fatal("a rewrite did not change the signature")
	}
	// Same size and mtime, another file renamed over it: only the identity differs (Unix).
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		fi, _ := os.Stat(p)
		other := filepath.Join(dir, "other")
		if err := os.WriteFile(other, []byte("three"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(other, fi.ModTime(), fi.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(other, p); err != nil {
			t.Fatal(err)
		}
		if fileIdentity(fi) == "" {
			t.Fatal("no file identity on a Unix system")
		}
		if d := fileSignature(p); d == c {
			t.Fatal("a rename over the file did not change the signature")
		}
	}
	// A later time changes it too, and so does the mode.
	later := time.Now().Add(time.Hour)
	_ = os.Chtimes(p, later, later)
	if fileSignature(p) == c {
		t.Fatal("a new mtime did not change the signature")
	}
}

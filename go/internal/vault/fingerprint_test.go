package vault

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

	// Same size and mtime, another file renamed over it: only the identity differs.
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	identity := fileIdentity(p, fi)
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd", "netbsd", "openbsd", "windows":
		if identity == "" {
			t.Fatalf("no file identity on %s", runtime.GOOS)
		}
	default:
		t.Logf("%s has no file identity: the signature is size, time and mode only", runtime.GOOS)
	}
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
	d := fileSignature(p)
	if identity != "" && d == c {
		t.Fatal("a rename over the file did not change the signature")
	}

	// A mode change alone (no content, time or identity change) changes it.
	before := fileSignature(p)
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p, 0o600)
	if after := fileSignature(p); after == before {
		t.Fatalf("a mode change alone did not change the signature: %q", after)
	}
	_ = os.Chmod(p, 0o600)

	// A later mtime changes it too.
	pre := fileSignature(p)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	if fileSignature(p) == pre {
		t.Fatal("a new mtime did not change the signature")
	}
}

// A file that cannot be examined is not a file that does not exist: the signature
// says so, and the fingerprint is then "unknown", never a stable "missing".
func TestFileSignatureDistinguishesAnErrorFromMissing(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and a non-root user")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(sub, "keychain.json")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0o700)
	got := fileSignature(p)
	if !strings.HasPrefix(got, "err:") {
		t.Fatalf("an untraversable directory gave %q, want an err: marker", got)
	}
	if got == "-" || got == fileSignature(filepath.Join(dir, "missing")) {
		t.Fatalf("an error must not look like a missing file: %q", got)
	}
	// Persistent errors are not stable: the fingerprint is unknown.
	v := &Vault{keychainPath: p}
	if _, known := v.fingerprintFiles(); known {
		t.Fatal("a fingerprint with an unreadable file must be unknown")
	}
}

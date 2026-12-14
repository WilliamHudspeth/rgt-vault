package providers

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheckThrowawayKeychain(t *testing.T) {
	tmp := t.TempDir()
	real := []string{"/Users/dev/Library/Keychains/login.keychain-db", "/Library/Keychains/System.keychain"}
	good := filepath.Join(tmp, "rgt-test-1.keychain-db")
	if err := checkThrowawayKeychain(good, tmp, real); err != nil {
		t.Fatalf("good path refused: %v", err)
	}
	other := t.TempDir()
	for name, path := range map[string]string{
		"empty":         "",
		"relative":      "rgt-test-1.keychain-db",
		"login":         "/Users/dev/Library/Keychains/login.keychain-db",
		"login legacy":  "/Users/dev/Library/Keychains/login.keychain",
		"system":        "/Library/Keychains/System.keychain",
		"wrong name":    filepath.Join(tmp, "login.keychain-db"),
		"wrong ext":     filepath.Join(tmp, "rgt-test-1.db"),
		"outside tmp":   filepath.Join(other, "rgt-test-1.keychain-db"),
		"subdir of tmp": filepath.Join(tmp, "sub", "rgt-test-1.keychain-db"),
	} {
		if err := checkThrowawayKeychain(path, tmp, real); err == nil {
			t.Errorf("%s: %q accepted", name, path)
		}
	}
	// A listed real keychain that sits in the test directory is still refused.
	if err := checkThrowawayKeychain(good, tmp, []string{good}); err == nil {
		t.Error("a real keychain inside the test dir accepted")
	}
	// A file that already exists is not ours.
	if err := os.WriteFile(good, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkThrowawayKeychain(good, tmp, real); err == nil {
		t.Error("existing keychain accepted")
	}
	// A symlink in the test directory to a real keychain that is ALSO there is
	// refused (resolved to the same file, and in any case it already exists:
	// resolving the final component is defence in depth, not the only barrier).
	if runtime.GOOS != "windows" {
		tmp2 := t.TempDir()
		realInside := filepath.Join(tmp2, "login.keychain-db")
		_ = os.WriteFile(realInside, nil, 0o600)
		link := filepath.Join(tmp2, "rgt-test-9.keychain-db")
		if err := os.Symlink(realInside, link); err != nil {
			t.Fatal(err)
		}
		if err := checkThrowawayKeychain(link, tmp2, []string{realInside}); err == nil {
			t.Error("a symlink to a real keychain in the same directory accepted")
		}
	}
	// A symlink to a real keychain does not pass for a throw-away file.
	if runtime.GOOS != "windows" {
		realDir := t.TempDir()
		realFile := filepath.Join(realDir, "login.keychain-db")
		_ = os.WriteFile(realFile, nil, 0o600)
		link := filepath.Join(tmp, "rgt-test-2.keychain-db")
		if err := os.Symlink(realFile, link); err != nil {
			t.Fatal(err)
		}
		if err := checkThrowawayKeychain(link, tmp, []string{realFile}); err == nil {
			t.Error("symlink to a real keychain accepted")
		}
	}
}

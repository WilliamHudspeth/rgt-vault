package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// RGT-546 (PR #72 review): when the public key cannot be written, keygen
// removes the private key it had just created, so a rerun is not refused
// over a lone private key.
func TestCapTokenKeygenCleansUpAfterPublicWriteFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the user cannot write to (POSIX modes, non-root)")
	}
	isolateEnv(t)
	dir := privateDir(t)
	roDir := filepath.Join(dir, "ro")
	if err := os.Mkdir(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })
	priv, pub := filepath.Join(dir, "a.key"), filepath.Join(roDir, "a.pub")
	code, out, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code == 0 || !strings.Contains(stderr, "writing public key") {
		t.Fatalf("keygen into a read-only directory: %d %q %q", code, out, stderr)
	}
	if _, err := os.Lstat(priv); !os.IsNotExist(err) {
		t.Fatalf("the private key was left behind after the public key could not be written: %v", err)
	}
	// With the directory writable again the same command works (no lone key).
	if err := os.Chmod(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub); code != 0 {
		t.Fatalf("rerun: %d %q", code, stderr)
	}
}

// RGT-546: keygen killed between its two writes leaves only the private key.
// A rerun says how to recover, and --resume writes the public key from it
// without touching the private key or overwriting anything.
func TestCapTokenKeygenResume(t *testing.T) {
	isolateEnv(t)
	dir := privateDir(t)
	priv, pub := keygen(t, dir, "a")
	want := mustRead(t, pub)
	before := mustRead(t, priv)
	if err := os.Remove(pub); err != nil { // the kill
		t.Fatal(err)
	}

	code, _, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code == 0 || !strings.Contains(stderr, "--resume") || !strings.Contains(stderr, "interrupted keygen") {
		t.Fatalf("rerun after an interrupted keygen: %d %q", code, stderr)
	}
	if _, err := os.Lstat(pub); !os.IsNotExist(err) {
		t.Fatal("a refused keygen wrote the public key")
	}

	code, out, stderr := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", priv, "--out-public", pub)
	if code != 0 || !strings.Contains(out, "key id") {
		t.Fatalf("--resume: %d %q %q", code, out, stderr)
	}
	if got := mustRead(t, pub); string(got) != string(want) {
		t.Fatalf("the resumed public key differs from the original:\n%s\n%s", got, want)
	}
	if string(mustRead(t, priv)) != string(before) {
		t.Fatal("--resume changed the private key")
	}

	// Nothing to resume / nothing to overwrite.
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", priv, "--out-public", pub); code == 0 || !strings.Contains(stderr, "already exists") {
		t.Errorf("--resume over an existing public key: %d %q", code, stderr)
	}
	if code, _, stderr := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", filepath.Join(dir, "none.key"), "--out-public", filepath.Join(dir, "none.pub")); code == 0 || !strings.Contains(stderr, "nothing to resume") {
		t.Errorf("--resume without a private key: %d %q", code, stderr)
	}
	// A private key that does not pass the checks is not turned into a public key.
	if runtime.GOOS != "windows" {
		p2, pub2 := keygen(t, privateDir(t), "b")
		_ = os.Remove(pub2)
		if err := os.Chmod(p2, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runCLI(t, "", "captoken", "keygen", "--resume", "--out-private", p2, "--out-public", pub2); code == 0 {
			t.Error("--resume read a world-readable private key")
		}
		if _, err := os.Lstat(pub2); !os.IsNotExist(err) {
			t.Error("--resume wrote a public key from a refused private key")
		}
	}
}

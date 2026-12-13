//go:build unix

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// RGT-546 (PR #72 review): the v2 HMAC key of `serve --harness-key-file` is
// read like every other secret (`captoken mint --hmac-key-file` already
// refused a 0644 key; serve accepted it), and the public keys of
// --harness-pubkey-file sit in folders nobody else can write to.
func TestStackHarnessKeyPermissions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const key = "ab" // 64 hex chars below
	hexKey := strings.Repeat(key, 32) + "\n"
	hk := filepath.Join(dir, "harness.key")
	if err := os.WriteFile(hk, []byte(hexKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); err != nil {
		t.Fatalf("a 0600 HMAC key: %v", err)
	}

	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
		if err := os.Chmod(hk, mode); err != nil {
			t.Fatal(err)
		}
		_, err := openCapStack(t, StackOptions{HarnessKeyFile: hk})
		if err == nil || !errors.Is(err, secfile.ErrInsecure) || !strings.Contains(err.Error(), "chmod 600") ||
			!strings.Contains(err.Error(), "defaultMode 0400") || !strings.Contains(err.Error(), "init container") {
			t.Errorf("HMAC key with mode %v: %v", mode, err)
		}
		if err != nil && strings.Contains(err.Error(), strings.Repeat(key, 8)) {
			t.Errorf("the refusal leaks key text: %v", err)
		}
	}
	if err := os.Chmod(hk, 0o600); err != nil {
		t.Fatal(err)
	}
	// A folder others can write to: they could swap the key.
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); !errors.Is(err, secfile.ErrInsecure) {
		t.Errorf("HMAC key in a group-writable folder: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A key far over any real size is refused, not read whole.
	if err := os.WriteFile(hk, []byte(strings.Repeat("a", captoken.MaxHMACKeyFile+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); !errors.Is(err, secfile.ErrTooLarge) {
		t.Errorf("oversized HMAC key: %v", err)
	}
	// Whitespace is still trimmed and an empty file refused.
	if err := os.WriteFile(hk, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("empty HMAC key: %v", err)
	}

	// Public key in a group-writable folder: refused by serve's loader too.
	_, pub, _ := writeEd25519Pair(t, dir)
	if _, err := openCapStack(t, StackOptions{HarnessPubKeyFiles: []string{pub}}); err != nil {
		t.Fatalf("public key in a private folder: %v", err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessPubKeyFiles: []string{pub}}); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("public key in a group-writable folder: %v", err)
	}
	_ = os.Chmod(dir, 0o700)
}

// RGT-546 review: the HMAC key reached through a symlink is checked at every
// hop, so a link in a folder anyone can write to (re-pointable) is refused.
func TestStackHarnessKeyThroughLinks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, mode os.FileMode) string {
		d := filepath.Join(root, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	safe, ww, safe2 := mk("safe", 0o700), mk("ww", 0o777), mk("safe2", 0o700)
	hk := filepath.Join(safe, "harness.key")
	if err := os.WriteFile(hk, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hk, filepath.Join(safe2, "ok.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: filepath.Join(safe2, "ok.key")}); err != nil {
		t.Fatalf("a link in a safe folder: %v", err)
	}
	if err := os.Symlink(hk, filepath.Join(ww, "k")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ww, "k"), filepath.Join(safe2, "bad.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: filepath.Join(safe2, "bad.key")}); !errors.Is(err, secfile.ErrInsecure) {
		t.Errorf("a chain with a hop in a 0777 folder: %v", err)
	}
}

// RGT-546 review: an HMAC key delivered by systemd LoadCredential= (root-owned,
// group-readable through an ACL, 0440, on a read-only tmpfs) is accepted like
// the file provider accepts its master credential. A real credential cannot
// be made without root, so the credential check is stood in for: the test
// shows that serve asks for the credential rule (Options.Credential) at all.
func TestStackHarnessKeyFromCredential(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hk := filepath.Join(dir, "harness-credential")
	if err := os.WriteFile(hk, []byte(strings.Repeat("ab", 32)+"\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hk, 0o440); err != nil {
		t.Fatal(err)
	}
	// Without the credential rule a group-readable key is refused...
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); !errors.Is(err, secfile.ErrInsecure) {
		t.Fatalf("a 0440 key that is not a credential: %v", err)
	}
	// ...and accepted when it looks like what systemd delivers.
	var asked []string
	secfile.SetCredentialCheckForTest(t.Cleanup, func(p string) error { asked = append(asked, p); return nil })
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); err != nil {
		t.Fatalf("a credential-looking HMAC key: %v", err)
	}
	if len(asked) == 0 {
		t.Fatal("the credential rule was never consulted")
	}
	// A credential that fails the rule is still refused, with the container advice.
	secfile.SetCredentialCheckForTest(t.Cleanup, func(string) error { return errors.New("not on a tmpfs") })
	if _, err := openCapStack(t, StackOptions{HarnessKeyFile: hk}); !errors.Is(err, secfile.ErrInsecure) {
		t.Fatalf("a 0440 key that fails the credential rule: %v", err)
	}
}

// Kilo: a root-owned 0400/0600 secret mounted for a non-root server fails at
// open with EACCES, not as an insecure file; the container advice applies too.
func TestStackHarnessKeyUnreadableGetsContainerAdvice(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a 0000 file")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hk := filepath.Join(dir, "harness.key")
	if err := os.WriteFile(hk, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hk, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hk, 0o600) })
	_, err := openCapStack(t, StackOptions{HarnessKeyFile: hk})
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "defaultMode 0400") || !strings.Contains(err.Error(), "init container") {
		t.Fatalf("an unreadable HMAC key: %v", err)
	}
}

// Kilo: serve and mint read the HMAC key with ONE bound (captoken.MaxHMACKeyFile):
// exactly that size is read, one byte more is refused by both.
func TestHarnessKeyBoundIsOneConstant(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		n  int
		ok bool
	}{{captoken.MaxHMACKeyFile, true}, {captoken.MaxHMACKeyFile + 1, false}} {
		p := filepath.Join(dir, "k")
		if err := secfile.ReplaceSecret(p, []byte(strings.Repeat("a", c.n))); err != nil {
			t.Fatal(err)
		}
		_, err := openCapStack(t, StackOptions{HarnessKeyFile: p})
		if (err == nil) != c.ok || (!c.ok && !errors.Is(err, secfile.ErrTooLarge)) {
			t.Errorf("serve with a %d-byte key: %v", c.n, err)
		}
	}
}

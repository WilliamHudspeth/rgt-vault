//go:build unix

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		if err == nil || !errors.Is(err, secfile.ErrInsecure) || !strings.Contains(err.Error(), "chmod 600") {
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
	if err := os.WriteFile(hk, []byte(strings.Repeat("a", maxHarnessKeyFile+1)), 0o600); err != nil {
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

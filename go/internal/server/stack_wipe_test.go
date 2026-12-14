package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/totp"
)

// RGT-515: the TOTP secret file's bytes are wiped as soon as the verifier
// has its own decoded key, and the verifier still works afterwards.
func TestNewTOTPVerifierWipesFileBuffer(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	dir := t.TempDir()
	path := filepath.Join(dir, "totp.secret")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var seen []byte
	observeTOTPSecret = func(b []byte) { seen = b }
	t.Cleanup(func() { observeTOTPSecret = nil })

	v, err := newTOTPVerifier(path)
	if err != nil {
		t.Fatalf("newTOTPVerifier: %v", err)
	}
	if len(seen) != len(secret) {
		t.Fatalf("observer saw %d bytes, want the %d-byte secret (trimmed)", len(seen), len(secret))
	}
	if !bytes.Equal(seen, make([]byte, len(seen))) {
		t.Fatalf("TOTP file buffer not wiped: %q", seen)
	}
	// The verifier owns its own key: it accepts a real code now.
	code, err := totp.Generate(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify(code) {
		t.Fatal("verifier rejects a valid code after the file buffer was wiped")
	}
}

func TestNewTOTPVerifierWipesOnBadSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "totp.secret")
	if err := os.WriteFile(path, []byte("not base32 !!!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var seen []byte
	observeTOTPSecret = func(b []byte) { seen = b }
	t.Cleanup(func() { observeTOTPSecret = nil })
	if _, err := newTOTPVerifier(path); err == nil {
		t.Fatal("want an error for an invalid secret")
	}
	if len(seen) == 0 {
		t.Fatal("observer not called on the error path: the buffer may not be wiped there")
	}
	if strings.Trim(string(seen), "\x00") != "" {
		t.Fatalf("buffer not wiped on error: %q", seen)
	}
}

func TestReadTOTPSecretSingleBufferLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "totp.secret")
	var refused []byte
	observeTOTPFileBuf = func(b []byte) { refused = b }
	t.Cleanup(func() { observeTOTPFileBuf = nil })
	big := bytes.Repeat([]byte("A"), maxTOTPSecretFile+1)
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readTOTPSecret(path); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize file: %v", err)
	}
	// A refusal wipes what it read (review L3).
	if len(refused) == 0 || !bytes.Equal(refused, make([]byte, len(refused))) {
		t.Fatalf("the oversize file's read buffer was not wiped: %d bytes, first %q", len(refused), refused[:min(8, len(refused))])
	}
	exact := bytes.Repeat([]byte("A"), maxTOTPSecretFile)
	if err := os.WriteFile(path, exact, 0o600); err != nil {
		t.Fatal(err)
	}
	b, _, err := readTOTPSecret(path)
	if err != nil || len(b) != maxTOTPSecretFile {
		t.Fatalf("file of exactly the maximum: len %d, %v", len(b), err)
	}
	if err := os.WriteFile(path, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused = nil
	if _, _, err := readTOTPSecret(path); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("blank file: %v", err)
	}
	if len(refused) == 0 {
		t.Fatal("the blank file's refusal did not wipe its buffer")
	}
}

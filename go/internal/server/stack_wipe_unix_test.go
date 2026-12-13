//go:build unix

package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RGT-515: the harness key buffer read for the HMAC verifier is wiped once
// the verifier has its own copy; the verifier keeps working.
func TestCapabilityVerifierWipesHarnessKeyBuffer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hk := filepath.Join(dir, "harness.key")
	if err := os.WriteFile(hk, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var seen []byte
	observeHarnessKey = func(b []byte) { seen = b }
	t.Cleanup(func() { observeHarnessKey = nil })

	v, desc, err := capabilityVerifier(StackOptions{HarnessKeyFile: hk})
	if err != nil || v == nil {
		t.Fatalf("capabilityVerifier: %v %q", err, desc)
	}
	if len(seen) != 64 {
		t.Fatalf("observer saw %d bytes, want the 64-byte key", len(seen))
	}
	if !bytes.Equal(seen, make([]byte, len(seen))) {
		t.Fatalf("harness key buffer not wiped: %q", seen)
	}
}

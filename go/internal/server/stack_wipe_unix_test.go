//go:build unix

package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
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

	// The verifier copied the key before the wipe (captoken keeps its own
	// copy): tokens signed with the real key still verify, and a token made
	// with an all-zero key of the same length (what a verifier aliasing the
	// wiped buffer would accept) is refused (review L3).
	realKey := []byte(strings.Repeat("ab", 32))
	signer, err := captoken.NewHMACTokenVerifier(realKey)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := signer.Sign("agent", "ns.name", 1, nil, 60)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(tok); err != nil {
		t.Fatalf("a token signed with the harness key no longer verifies after the wipe: %v", err)
	}
	zeroSigner, err := captoken.NewHMACTokenVerifier(make([]byte, len(realKey)))
	if err != nil {
		t.Fatal(err)
	}
	zeroTok, err := zeroSigner.Sign("agent", "ns.name", 1, nil, 60)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(zeroTok); err == nil {
		t.Fatal("a token signed with an all-zero key was accepted: the verifier aliases the wiped buffer")
	}
}

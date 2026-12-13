//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// Kilo: mint reads the HMAC key under the same credential rule as serve, so a
// key delivered by systemd LoadCredential= works on both sides. (A real
// credential cannot be made without root: the credential check is stood in for.)
func TestMintHMACKeyFromCredential(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root: ownership rules differ")
	}
	isolateEnv(t)
	dir := privateDir(t)
	hk := filepath.Join(dir, "cred")
	if err := os.WriteFile(hk, []byte(strings.Repeat("cd", 32)+"\n"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hk, 0o440); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "", "captoken", "mint", "--hmac-key-file", hk, "--agent", "a", "--capability", "c"); code == 0 {
		t.Fatal("a 0440 key that is not a credential was accepted")
	}
	secfile.SetCredentialCheckForTest(t.Cleanup, func(string) error { return nil })
	if code, out, stderr := runCLI(t, "", "captoken", "mint", "--hmac-key-file", hk, "--agent", "a", "--capability", "c"); code != 0 || out == "" {
		t.Fatalf("a credential-looking key: exit %d err %q", code, stderr)
	}
}

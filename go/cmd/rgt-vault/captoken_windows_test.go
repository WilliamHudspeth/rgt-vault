//go:build windows

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// RGT-546 (PR #72 review): on Windows `captoken mint --key` checks the
// private key file's ACL (it used to check nothing: mode bits do not describe
// an ACL). keygen writes an owner+SYSTEM ACL; a file anyone can read is
// refused with the icacls fix, for the Ed25519 key and the HMAC key alike.
func TestCapTokenMintRefusesLooseACLOnWindows(t *testing.T) {
	isolateEnv(t)
	dir := privateDir(t)
	priv, _ := keygen(t, dir, "a")
	winacltest.AssertOwnerOnly(t, priv)
	if tok, _ := mint(t, "", "--key", priv, "--agent", "a", "--capability", "c"); tok == "" {
		t.Fatal("a freshly generated key was refused")
	}

	winacltest.Loosen(t, priv)
	code, out, stderr := runCLI(t, "", "captoken", "mint", "--key", priv, "--agent", "a", "--capability", "c")
	if code == 0 || out != "" || !strings.Contains(stderr, "icacls") {
		t.Fatalf("mint --key with an Everyone ACL: exit %d out %q err %q", code, out, stderr)
	}
	if _, err := captoken.LoadEd25519PrivateKeyFile(priv); err == nil {
		t.Fatal("LoadEd25519PrivateKeyFile accepted an Everyone ACL")
	}
	if _, err := os.Stat(priv); err != nil {
		t.Fatal(err)
	}
}

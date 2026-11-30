//go:build windows

package providers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/danieljoos/wincred"
)

// TestWinVaultOnRealCredentialManager checks the Python-keyring (WinVault)
// convention against the real Credential Manager. Python's behaviour is
// reproduced from keyring 25.7 source (winvault.go); this test is the part
// that could not be run by the author on Windows and is the compat check the
// plan asked for: entries written here must be readable by Python
// keyring.get_password(service, user) and vice versa.
func TestWinVaultOnRealCredentialManager(t *testing.T) {
	service := fmt.Sprintf("rgt_vault_wintest_%d", time.Now().UnixNano())
	t.Cleanup(func() { cleanupLiveKeyring(service, "master_key"); cleanupLiveKeyring(service, "other") })

	if err := platformKeyringSet(service, "master_key", "AAECAw=="); err != nil {
		t.Fatal(err)
	}
	// Python's layout: TargetName == service, UserName == user, UTF-16LE blob.
	c, err := wincred.GetGenericCredential(service)
	if err != nil {
		t.Fatalf("entry must live under the bare service name: %v", err)
	}
	if c.UserName != "master_key" || string(c.CredentialBlob) != string(encodeWinBlob("AAECAw==")) {
		t.Fatalf("unexpected credential layout: user=%q blob=%x", c.UserName, c.CredentialBlob)
	}
	if v, err := platformKeyringGet(service, "master_key"); err != nil || v != "AAECAw==" {
		t.Fatalf("get: %q %v", v, err)
	}

	// A second user collides: the first entry moves to "<user>@<service>".
	if err := platformKeyringSet(service, "other", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := wincred.GetGenericCredential("master_key@" + service); err != nil {
		t.Fatalf("collision must preserve the old entry under the compound target: %v", err)
	}
	if v, _ := platformKeyringGet(service, "master_key"); v != "AAECAw==" {
		t.Fatalf("compound lookup: %q", v)
	}

	if _, err := platformKeyringGet(service+"-missing", "nobody"); err != errKeyNotFound {
		t.Fatalf("missing: %v", err)
	}
}

// RGT-535 on the real Credential Manager: a per-vault entry is its own
// generic credential "<service>:<user>:<vault-id>" and does NOT disturb the
// Python-convention shared credential (bare target "<service>").
func TestOwnEntryOnRealCredentialManager(t *testing.T) {
	service := fmt.Sprintf("rgt_vault_wintest_%d", time.Now().UnixNano())
	id := "5a11c0de-0000-4000-8000-000000000002"
	own, prev := OwnAccount("master_key", id), PrevAccount("master_key", id)
	t.Cleanup(func() {
		cleanupLiveKeyring(service, "master_key")
		_ = platformOwnDelete(service, own)
		_ = platformOwnDelete(service, prev)
	})
	if err := platformKeyringSet(service, "master_key", "shared-value"); err != nil {
		t.Fatal(err)
	}
	if err := platformOwnSet(service, own, "own-value"); err != nil {
		t.Fatal(err)
	}
	if err := platformOwnSet(service, prev, "prev-value"); err != nil {
		t.Fatal(err)
	}
	c, err := wincred.GetGenericCredential(service + ":" + own)
	if err != nil || c.UserName != own || string(c.CredentialBlob) != "own-value" {
		t.Fatalf("own credential layout: %v", err)
	}
	if len(service+":"+prev) > winMaxTargetLength {
		t.Fatal("target too long")
	}
	// The shared credential is still the bare target, untouched.
	s, err := wincred.GetGenericCredential(service)
	if err != nil || s.UserName != "master_key" {
		t.Fatalf("shared credential moved: %v", err)
	}
	if _, err := wincred.GetGenericCredential("master_key@" + service); err == nil {
		t.Fatal("a per-vault write must not trigger the WinVault collision move")
	}
	if v, err := platformKeyringGet(service, "master_key"); err != nil || v != "shared-value" {
		t.Fatalf("shared read: %q %v", v, err)
	}
	if v, err := platformOwnGet(service, own); err != nil || v != "own-value" {
		t.Fatalf("own read: %q %v", v, err)
	}
	if err := platformOwnDelete(service, prev); err != nil {
		t.Fatal(err)
	}
	if _, err := platformOwnGet(service, prev); err != errKeyNotFound {
		t.Fatalf("deleted: %v", err)
	}
	if err := platformOwnDelete(service, prev); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if _, err := ownTarget(service, strings.Repeat("a", winMaxUserNameLength+1)); err == nil {
		t.Fatal("over-long account accepted")
	}
}

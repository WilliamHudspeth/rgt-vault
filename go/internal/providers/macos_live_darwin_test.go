//go:build darwin

package providers

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Live macOS Keychain test: seal through `security -i`, read back through
// find-generic-password, update in place with -U. Opt-in
// (RGT_TEST_MACOS_KEYCHAIN=1). It runs against a throw-away keychain file the
// test creates (prepareLiveKeychain), never the login keychain, and every
// security call fails after 15 s instead of hanging (RGT-507).
func TestLiveMacOSKeychain(t *testing.T) {
	if os.Getenv("RGT_TEST_MACOS_KEYCHAIN") != "1" {
		t.Skip("set RGT_TEST_MACOS_KEYCHAIN=1 to test against a throw-away keychain")
	}
	prepareLiveKeychain(t)
	service := fmt.Sprintf("rgt-vault-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = securityDelete(context.Background(), execRunner, service, "acct") })

	const secret = "c2VjcmV0LXZhbHVlLTEyMw=="
	if err := SealMacOSKeychain([]byte(secret), service, "acct", false); err != nil {
		t.Fatal(err)
	}
	got, err := NewMacOSKeychainProvider(service, "acct").GetMasterSecret()
	if err != nil || string(got) != secret {
		t.Fatalf("got %q %v", got, err)
	}
	if err := SealMacOSKeychain([]byte("other"), service, "acct", false); err == nil {
		t.Fatal("seal without -U must not overwrite")
	}
	// The update of an EXISTING item: the call that used to hang (a -T flag
	// made macOS ask for confirmation in a dialog nobody could answer).
	start := time.Now()
	if err := SealMacOSKeychain([]byte("other"), service, "acct", true); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("update took %v", d)
	}
	if got, err := NewMacOSKeychainProvider(service, "acct").GetMasterSecret(); err != nil || string(got) != "other" {
		t.Fatalf("after update: %q %v", got, err)
	}
	// A second and third update of the same item.
	for _, v := range []string{"third", "fourth"} {
		if err := SealMacOSKeychain([]byte(v), service, "acct", true); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := NewMacOSKeychainProvider(service, "acct").GetMasterSecret(); string(got) != "fourth" {
		t.Fatalf("after updates: %q", got)
	}

	// The keyring provider must write a value Python keyring can read raw.
	kp := NewKeyringProvider(service+"-kr", "master_key")
	t.Cleanup(func() { _ = securityDelete(context.Background(), execRunner, service+"-kr", "master_key") })
	raw, err := kp.RotateMasterSecret()
	if err != nil {
		t.Fatal(err)
	}
	stored, err := securityFind(context.Background(), execRunner, service+"-kr", "master_key")
	if err != nil || stored == "" || strings.HasPrefix(stored, "go-keyring-base64:") {
		t.Fatalf("keyring value must be stored raw, got %q %v", stored, err)
	}
	if got, err := kp.GetMasterSecret(); err != nil || len(got) != len(raw) {
		t.Fatalf("%v %v", got, err)
	}
	// Deleting twice: the second finds nothing and is not an error.
	for i := 0; i < 2; i++ {
		if err := securityDelete(context.Background(), execRunner, service, "acct"); err != nil {
			t.Fatalf("delete #%d: %v", i+1, err)
		}
	}
	if _, err := NewMacOSKeychainProvider(service, "acct").GetMasterSecret(); err == nil {
		t.Fatal("deleted item still readable")
	}
}

// The live tests refuse to start when the package is not aimed at a throw-away
// keychain: with macOSKeychainFile empty every command would use the login
// keychain.
func TestLiveKeychainRequiresThrowaway(t *testing.T) {
	if os.Getenv("RGT_TEST_MACOS_KEYCHAIN") != "1" {
		t.Skip("set RGT_TEST_MACOS_KEYCHAIN=1 to test against a throw-away keychain")
	}
	prepareLiveKeychain(t)
	if macOSKeychainFile == "" || !strings.Contains(macOSKeychainFile, "rgt-test-") {
		t.Fatalf("macOSKeychainFile = %q", macOSKeychainFile)
	}
	if commandTimeout > liveSecurityTimeout {
		t.Fatalf("commandTimeout = %v: a hung security call must fail fast", commandTimeout)
	}
}

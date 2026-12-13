//go:build darwin

package providers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Live tests never touch the developer's keychains (RGT-507). prepareLiveKeychain
// creates a keychain FILE of its own in the test's temp directory, unlocks it,
// and aims every `security` command of the package at it by naming it as the
// trailing keychain argument (macOSKeychainFile). Nothing is added to the
// default keychain or to the search list, and the file is deleted afterwards.
//
// Every call is bounded by a short deadline (liveSecurityTimeout), so a Keychain
// dialog that no one can answer fails the test in seconds, with the reason,
// instead of after the 60 s command timeout of each call.
//
// When a fresh keychain cannot be created, unlocked and written to (a locked-
// down machine, a session without access to securityd), the test is skipped
// with that reason, or fails when RGT_TEST_MACOS_KEYCHAIN_REQUIRED=1 (CI).
const liveSecurityTimeout = 15 * time.Second

func prepareLiveKeychain(t *testing.T) {
	t.Helper()
	required := os.Getenv("RGT_TEST_MACOS_KEYCHAIN_REQUIRED") == "1"
	unavailable := func(format string, args ...any) {
		t.Helper()
		if required {
			t.Fatalf(format, args...)
		}
		t.Skipf("cannot use a throw-away keychain: "+format, args...)
	}

	tmp := t.TempDir()
	path := filepath.Join(tmp, "rgt-test-"+randHex(t, 6)+".keychain-db")
	defaultBefore := securityOut(t, "default-keychain")
	listBefore := securityOut(t, "list-keychains")
	if err := checkThrowawayKeychain(path, tmp, realKeychains(t, defaultBefore, listBefore)); err != nil {
		t.Fatalf("refusing to run against %s: %v", path, err) // never skip: this is a safety stop
	}

	password := randHex(t, 16)
	step := func(what string, args ...string) {
		t.Helper()
		if out, err := runSecurity(liveSecurityTimeout, args...); err != nil {
			unavailable("%s failed: %v (%s)", what, err, strings.TrimSpace(out))
		}
	}
	step("create-keychain", "create-keychain", "-p", password, path)
	t.Cleanup(func() {
		_, _ = runSecurity(liveSecurityTimeout, "delete-keychain", path)
		_ = os.Remove(path)
		if got := securityOut(t, "default-keychain"); got != defaultBefore {
			t.Errorf("the default keychain changed: %q -> %q", defaultBefore, got)
		}
		if got := securityOut(t, "list-keychains"); got != listBefore {
			t.Errorf("the keychain search list changed: %q -> %q", listBefore, got)
		}
	})
	step("set-keychain-settings", "set-keychain-settings", "-lut", "3600", path)
	step("unlock-keychain", "unlock-keychain", "-p", password, path)
	// A canary: if even a plain write to a fresh unlocked keychain does not
	// finish, nothing below can work, and the reason is not this package.
	step("canary add-generic-password", "add-generic-password", "-s", "rgt-canary", "-a", "canary", "-w", "canary", path)

	oldFile, oldTimeout := macOSKeychainFile, commandTimeout
	macOSKeychainFile, commandTimeout = path, liveSecurityTimeout
	t.Cleanup(func() { macOSKeychainFile, commandTimeout = oldFile, oldTimeout })
}

// runSecurity runs /usr/bin/security with a deadline, returning its combined
// output (the keychain commands used here print no secrets).
func runSecurity(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, macOSSecurityTool, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return string(out), ctx.Err()
	}
	return string(out), err
}

func securityOut(t *testing.T, args ...string) string {
	t.Helper()
	out, _ := runSecurity(liveSecurityTimeout, args...)
	return strings.TrimSpace(out)
}

var quotedPath = regexp.MustCompile(`"([^"]+)"`)

// realKeychains lists every keychain this machine really uses.
func realKeychains(t *testing.T, defaultOut, listOut string) []string {
	t.Helper()
	var real []string
	for _, out := range []string{defaultOut, listOut} {
		for _, m := range quotedPath.FindAllStringSubmatch(out, -1) {
			real = append(real, m[1])
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		real = append(real,
			filepath.Join(home, "Library", "Keychains", "login.keychain-db"),
			filepath.Join(home, "Library", "Keychains", "login.keychain"))
	}
	return append(real, "/Library/Keychains/System.keychain", "/Library/Keychains/System.keychain-db")
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

//go:build windows

package servecmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// TightenFile on Windows replaces the folder-inherited ACL (SYSTEM,
// Administrators, the user, ...) with a protected owner+SYSTEM one, repairs a
// file that Everyone could read, and works on a file that is open (RGT-541).
func TestTightenFileDACL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil { // inherits the folder's ACL
		t.Fatal(err)
	}
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)

	winacltest.Loosen(t, p)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := TightenFile(p); err != nil { // idempotent, even while open
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)
}

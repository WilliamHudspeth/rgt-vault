//go:build windows

package servecmd

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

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

// A protected DACL of the current user and SYSTEM (what init makes) is left
// as it is; the same plus a group entry is cut back to the two.
func TestTightenFileKeepsOwnerAndSystemDropsGroups(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	set := func(sddl string) {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	me := u.User.Sid.String()
	set("D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)")
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)

	set("D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)(A;;FA;;;BA)")
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)

	set("D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)(A;;FR;;;AU)") // Authenticated Users
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)
}

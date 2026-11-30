//go:build windows

package servecmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	return s[strings.Index(s, "D:"):]
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	d, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, d, nil); err != nil {
		t.Fatal(err)
	}
}

func newFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil { // inherits the folder's ACL
		t.Fatal(err)
	}
	return p
}

func meSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// TightenFile on Windows replaces the folder-inherited ACL (SYSTEM,
// Administrators, the user, ...) with a protected owner+SYSTEM one, and works
// on a file that is open (RGT-541).
func TestTightenFileDACL(t *testing.T) {
	p := newFile(t)
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)

	// A loose, unprotected ACL is repaired, also while the file is open.
	winacltest.Loosen(t, p)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)
}

// The accounts of the trust set (the user, SYSTEM, Administrators) are kept
// as they are; this is the same set secfile accepts when it reads a key file.
func TestTightenFileLeavesTrustedDACLAlone(t *testing.T) {
	me := meSID(t)
	for _, sddl := range []string{
		"D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)",
		"D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)(A;;FA;;;BA)",
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)",
	} {
		p := newFile(t)
		setDACL(t, p, sddl)
		before := dacl(t, p)
		if err := TightenFile(p); err != nil {
			t.Fatal(err)
		}
		if after := dacl(t, p); after != before {
			t.Errorf("%s: DACL changed from %s to %s", sddl, before, after)
		}
	}
}

// Any other account, group or entry, with any access, is removed: Guest,
// Everyone, Users, Authenticated Users, Guests, and a deny entry. (An extra
// read-only entry for another local user was the review finding.)
func TestTightenFileRemovesOtherAccounts(t *testing.T) {
	me := meSID(t)
	for name, extra := range map[string]string{
		"guest account, read":    "(A;;FR;;;LG)",
		"guest account, full":    "(A;;FA;;;LG)",
		"everyone, read":         "(A;;FR;;;WD)",
		"users, read":            "(A;;FR;;;BU)",
		"authenticated users":    "(A;;FR;;;AU)",
		"guests group":           "(A;;FR;;;BG)",
		"a deny entry":           "(D;;FW;;;BG)",
		"read-only plus trusted": "(A;;FR;;;LG)(A;;FA;;;BA)",
	} {
		p := newFile(t)
		setDACL(t, p, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)"+extra)
		if err := TightenFile(p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Run(name, func(t *testing.T) { winacltest.AssertOwnerOnly(t, p) })
	}
}

// Run as SYSTEM, serve keeps SYSTEM and Administrators (so the administrator
// who ran init keeps access from an elevated prompt); any other account runs
// with itself and SYSTEM.
func TestDesiredSDDL(t *testing.T) {
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	user, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if got, want := desiredSDDL(system, system, admins), "D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)"; got != want {
		t.Errorf("as SYSTEM: %s, want %s", got, want)
	}
	if got, want := desiredSDDL(user, system, admins), "D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-21-1-2-3-1001)"; got != want {
		t.Errorf("as a user: %s, want %s", got, want)
	}
}

func TestSDDLACEs(t *testing.T) {
	aces, ok := sddlACEs("O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;WD)S:(AU;;FA;;;WD)")
	if !ok || len(aces) != 2 || aces[1] != "A;;FR;;;WD" {
		t.Errorf("got %v %v", aces, ok)
	}
	for _, bad := range []string{"no dacl", "D:P(A;;FA;;;SY", "D:P)A;;FA;;;SY("} {
		if _, ok := sddlACEs(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// An explicit but UNPROTECTED DACL naming only trusted accounts is still
// rewritten: it would pick up inherited entries again.
func TestTightenFileProtectsAnUnprotectedDACL(t *testing.T) {
	me := meSID(t)
	p := newFile(t)
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;" + me + ")(A;;FA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	d, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, d, nil); err != nil {
		t.Fatal(err)
	}
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p) // asserts "protected" too
}

// aclTrusted is the decision, tested on its own so that every leg is pinned:
// protection, owner, allow-only, no inherited entry, trusted trustees.
func TestACLTrusted(t *testing.T) {
	sid := func(s string) *windows.SID {
		x, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	me, system, admins := sid("S-1-5-21-1-2-3-1001"), sid("S-1-5-18"), sid("S-1-5-32-544")
	foreign := sid("S-1-5-21-1-2-3-4242")
	trusted := []*windows.SID{me, system, admins}
	good := []string{"A;;FA;;;S-1-5-21-1-2-3-1001", "A;;FA;;;SY"}
	for _, c := range []struct {
		name      string
		protected bool
		owner     *windows.SID
		aces      []string
		want      bool
	}{
		{"user + SYSTEM", true, me, good, true},
		{"owned by Administrators", true, admins, good, true},
		{"not protected", false, me, good, false},
		{"foreign owner", true, foreign, good, false},
		{"no owner", true, nil, good, false},
		{"no ACEs", true, me, nil, false},
		{"deny of a trusted SID", true, me, append([]string{"D;;FA;;;SY"}, good...), false},
		{"inherited entry of a trusted SID", true, me, []string{"A;ID;FA;;;SY"}, false},
		{"foreign trustee (also the owner)", true, foreign, []string{"A;;FA;;;S-1-5-21-1-2-3-4242"}, false},
		{"foreign trustee, trusted owner", true, me, append([]string{"A;;FR;;;S-1-5-21-1-2-3-4242"}, good...), false},
		{"unparseable ACE", true, me, []string{"A;;FA"}, false},
		{"unknown SID", true, me, []string{"A;;FA;;;ZZ"}, false},
	} {
		if got := aclTrusted(c.protected, c.owner, c.aces, trusted); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

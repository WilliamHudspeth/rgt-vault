//go:build windows

// Package winacltest is a test helper: it asserts that a file's DACL is the
// owner-only one the secret files must have on Windows, and builds a loose
// one to test repairs (RGT-541). Importing it from non-test code is a bug.
package winacltest

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// AssertOwnerOnly: Windows has no POSIX modes: "0600" must mean a protected DACL that grants
// full access to the current user and SYSTEM and nothing else, no inherited
// entry (RGT-541). AssertOwnerOnly reads the DACL of a real file.
func AssertOwnerOnly(t testing.TB, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	sddl := sd.String()
	i := strings.Index(sddl, "D:")
	if i < 0 {
		t.Fatalf("%s: no DACL: %s", path, sddl)
	}
	dacl := sddl[i+2:]
	if j := strings.Index(dacl, "S:"); j >= 0 {
		dacl = dacl[:j]
	}
	head, aceText, _ := strings.Cut(dacl, "(")
	if !strings.Contains(head, "P") {
		t.Errorf("%s: DACL is not protected (inherits from the folder): %s", path, sddl)
	}
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{u.User.Sid.String(): true, system.String(): true}
	seen := map[string]bool{}
	for _, ace := range strings.Split("("+aceText, ")(") {
		ace = strings.Trim(ace, "()")
		if ace == "" {
			continue
		}
		f := strings.Split(ace, ";")
		if len(f) < 6 || f[0] != "A" {
			t.Errorf("%s: unexpected ACE %q in %s", path, ace, sddl)
			continue
		}
		if strings.Contains(f[1], "ID") {
			t.Errorf("%s: inherited ACE %q in %s", path, ace, sddl)
		}
		sid, err := windows.StringToSid(f[5])
		if err != nil || !allowed[sid.String()] {
			t.Errorf("%s: ACE for %q (not the owner or SYSTEM) in %s", path, f[5], sddl)
			continue
		}
		seen[sid.String()] = true
	}
	if !seen[u.User.Sid.String()] {
		t.Errorf("%s: the owner has no ACE: %s", path, sddl)
	}
}

// Loosen gives Everyone full access, unprotected (what a file copied into a
// profile folder or made by a tool that ignores ACLs looks like).
func Loosen(t testing.TB, path string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// aclEntries returns the ACE bodies of the DACL of path and whether the
// DACL is protected.
func aclEntries(t testing.TB, path string) (aces []string, protected bool, sddl string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	sddl = sd.String()
	i := strings.Index(sddl, "D:")
	if i < 0 {
		t.Fatalf("%s: no DACL: %s", path, sddl)
	}
	dacl := sddl[i+2:]
	if j := strings.Index(dacl, "S:"); j >= 0 {
		dacl = dacl[:j]
	}
	head, aceText, _ := strings.Cut(dacl, "(")
	for _, ace := range strings.Split("("+aceText, ")(") {
		if ace = strings.Trim(ace, "()"); ace != "" {
			aces = append(aces, ace)
		}
	}
	return aces, strings.Contains(head, "P"), sddl
}

// onlyTrusted fails the test for any ACE that is not an allow entry for the
// current user or SYSTEM, and returns the number of entries.
func onlyTrusted(t testing.TB, path string, aces []string, sddl string) {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, ace := range aces {
		f := strings.Split(ace, ";")
		if len(f) < 6 || f[0] != "A" {
			t.Errorf("%s: unexpected ACE %q in %s", path, ace, sddl)
			continue
		}
		sid, err := windows.StringToSid(f[5])
		if err != nil || (!sid.Equals(u.User.Sid) && !sid.Equals(system)) {
			t.Errorf("%s: ACE for %q (not the owner or SYSTEM) in %s", path, f[5], sddl)
		}
	}
	if len(aces) != 2 {
		t.Errorf("%s: want exactly 2 entries (owner, SYSTEM), got %d: %s", path, len(aces), sddl)
	}
}

// AssertOwnerOnlyDir asserts that a directory has the protected owner+SYSTEM
// DACL whose entries are inheritable by files and subdirectories (OI)(CI).
func AssertOwnerOnlyDir(t testing.TB, path string) {
	t.Helper()
	aces, protected, sddl := aclEntries(t, path)
	if !protected {
		t.Errorf("%s: DACL is not protected: %s", path, sddl)
	}
	onlyTrusted(t, path, aces, sddl)
	for _, ace := range aces {
		f := strings.Split(ace, ";")
		if len(f) >= 2 && (!strings.Contains(f[1], "OI") || !strings.Contains(f[1], "CI") || strings.Contains(f[1], "ID")) {
			t.Errorf("%s: entry %q is not an explicit (OI)(CI) entry: %s", path, ace, sddl)
		}
	}
}

// AssertInheritedOwnerOnly asserts that a file made inside a directory
// protected with AssertOwnerOnlyDir's DACL inherited exactly the owner and
// SYSTEM entries, and nothing else (no Users, no Everyone).
func AssertInheritedOwnerOnly(t testing.TB, path string) {
	t.Helper()
	aces, _, sddl := aclEntries(t, path)
	onlyTrusted(t, path, aces, sddl)
	for _, ace := range aces {
		if f := strings.Split(ace, ";"); len(f) >= 2 && !strings.Contains(f[1], "ID") {
			t.Errorf("%s: entry %q is not inherited: %s", path, ace, sddl)
		}
	}
}

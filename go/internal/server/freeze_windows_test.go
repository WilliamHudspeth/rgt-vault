//go:build windows

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

func setDirDACL(t *testing.T, dir, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func meSID(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// RGT-553 (Windows): a freeze directory whose ACL lets Users, Everyone,
// Authenticated Users or any other account delete or add files, or change the
// ACL, is refused with --allow-writable-freeze-dir named, and accepted with a
// warning under that flag. A directory that other accounts can only read is
// fine (the server itself runs as the owner or SYSTEM).
func TestFreezeDirACLWindows(t *testing.T) {
	me := "(A;OICI;FA;;;" + meSID(t) + ")(A;OICI;FA;;;SY)"
	for name, extra := range map[string]string{
		"everyone full":            "(A;OICI;FA;;;WD)",
		"users modify":             "(A;OICI;0x1301bf;;;BU)",
		"authenticated users mod":  "(A;OICI;0x1301bf;;;AU)",
		"users write data":         "(A;OICI;FW;;;BU)",
		"users delete child":       "(A;;0x40;;;BU)",
		"users change permissions": "(A;;0x40000;;;BU)",
		"guest full":               "(A;OICI;FA;;;LG)",
		// the freeze file made in the folder inherits these (review MED-2)
		"inherit-only modify for users": "(A;OIIO;0x1301bf;;;BU)",
		"inherit-only delete":           "(A;OIIO;0x10000;;;AU)",
		// a conditional allow grants like an allow (review LOW-1)
		"conditional allow for everyone": "(XA;OICI;FA;;;WD;(Member_of {SID(WD)}))",
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t)
			setDirDACL(t, dir, "D:P"+me+extra)
			file := filepath.Join(dir, "freeze")
			_, err := openFreezeStack(t, file, false)
			if err == nil || !strings.Contains(err.Error(), "--allow-writable-freeze-dir") ||
				strings.Contains(err.Error(), "insecure secret file") {
				t.Fatalf("loose directory: %v", err)
			}
			s, err := openFreezeStack(t, file, true)
			if err != nil {
				t.Fatalf("with the override: %v", err)
			}
			found := false
			for _, w := range s.PolicyWarnings {
				found = found || strings.Contains(w, "--allow-writable-freeze-dir")
			}
			if !found {
				t.Fatalf("no warning with the override: %v", s.PolicyWarnings)
			}
		})
	}
}

// Read access, an inherit-only entry for subfolders only, deny entries and
// CREATOR OWNER do not make a directory writable.
func TestFreezeDirACLWindowsReadersAccepted(t *testing.T) {
	me := "(A;OICI;FA;;;" + meSID(t) + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	for name, extra := range map[string]string{
		"owner, SYSTEM, Administrators": "",
		"users read and execute":        "(A;OICI;FRFX;;;BU)",
		"everyone read":                 "(A;OICI;FR;;;WD)",
		"inherit-only for subfolders":   "(A;CIIO;0x1301bf;;;BU)",
		"creator owner (inherit-only)":  "(A;OICIIO;FA;;;CO)",
		"users may create subfolders":   "(A;;0x4;;;BU)",
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t)
			setDirDACL(t, dir, "D:P"+me+extra)
			if _, err := openFreezeStack(t, filepath.Join(dir, "freeze"), false); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

// A directory made owner-only by secfile (what an operator gets from
// icacls /inheritance:r with SYSTEM and Administrators) is accepted.
func TestFreezeDirACLWindowsOwnerOnlyAccepted(t *testing.T) {
	dir := privateDir(t)
	winacltest.Loosen(t, dir)
	setDirDACL(t, dir, "D:P(A;OICI;FA;;;"+meSID(t)+")(A;OICI;FA;;;SY)")
	if _, err := openFreezeStack(t, filepath.Join(dir, "freeze"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
}

// RGT-553 review MED-2: a drive root is refused as the freeze folder (stock
// C:\ gives Authenticated Users Modify on what is made in it), and so is an
// existing freeze file whose own ACL lets another account delete it.
func TestFreezeDriveRootAndExistingFileWindows(t *testing.T) {
	root := os.Getenv("SystemDrive") + `\`
	_, problems, err := resolveFreezeFile(filepath.Join(root, "rgt-freeze-test"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(problems, ";"), "drive root") {
		t.Errorf("a drive root was accepted as the freeze folder: %v", problems)
	}

	dir := privateDir(t)
	setDirDACL(t, dir, "D:P(A;OICI;FA;;;"+meSID(t)+")(A;OICI;FA;;;SY)")
	file := filepath.Join(dir, "frozen")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setDirDACL(t, file, "D:P(A;;FA;;;"+meSID(t)+")(A;;FA;;;SY)")
	if _, problems, err := resolveFreezeFile(file); err != nil || len(problems) != 0 {
		t.Fatalf("owner-only freeze file: %v %v", problems, err)
	}
	setDirDACL(t, file, "D:P(A;;FA;;;"+meSID(t)+")(A;;FA;;;SY)(A;;0x10000;;;BU)")
	_, problems, err = resolveFreezeFile(file)
	if err != nil || !strings.Contains(strings.Join(problems, ";"), "freeze file") {
		t.Errorf("a freeze file that Users may delete was accepted: %v %v", problems, err)
	}
}

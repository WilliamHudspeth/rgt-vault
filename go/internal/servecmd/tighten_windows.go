//go:build windows

package servecmd

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// tightenFile makes the DACL of path a protected one that grants full access
// to the current user and SYSTEM only, and drops every inherited entry (the
// profile's Administrators, other users, ...), so `icacls` lists exactly two
// entries. It works on a file that another process has open.
//
// A file that is already like that is left alone, and so is one whose
// protected DACL names only SYSTEM, the current user and other individual
// user accounts: `serve` run as SYSTEM (a scheduled task or service) must not
// lock out the administrator whose files `init` made (owner + SYSTEM). Group
// entries (Administrators, Users, Everyone, Authenticated Users) and
// inherited entries are always removed.
func tightenFile(path string, _ os.FileInfo) error {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("current user SID: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	if ok, err := daclIsOwnerOnly(path, me.User.Sid, system); err == nil && ok {
		return nil
	}
	sddl := "D:P(A;;FA;;;" + me.User.Sid.String() + ")"
	if !me.User.Sid.Equals(system) {
		sddl += "(A;;FA;;;SY)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build DACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("build DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("restricting the ACL of %s: %w", path, err)
	}
	return nil
}

// daclIsOwnerOnly reports whether path has a protected DACL made only of
// allow entries for me, SYSTEM and individual user accounts.
func daclIsOwnerOnly(path string, me, system *windows.SID) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		return false, err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false, err
	}
	s := sd.String()
	i := strings.Index(s, "D:")
	if i < 0 {
		return false, nil
	}
	body := s[i+2:]
	if j := strings.Index(body, "S:"); j >= 0 {
		body = body[:j]
	}
	n := 0
	for _, ace := range strings.Split(strings.Trim(body[strings.Index(body+"(", "("):], "()"), ")(") {
		if ace == "" {
			continue
		}
		f := strings.Split(ace, ";")
		if len(f) < 6 || f[0] != "A" || strings.Contains(f[1], "ID") {
			return false, nil
		}
		sid, err := windows.StringToSid(f[5])
		if err != nil {
			return false, nil
		}
		if !sid.Equals(me) && !sid.Equals(system) {
			if _, _, typ, err := sid.LookupAccount(""); err != nil || typ != windows.SidTypeUser {
				return false, nil
			}
		}
		n++
	}
	return n > 0, nil
}

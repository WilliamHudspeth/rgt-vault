//go:build windows

package servecmd

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// tightenFile makes the DACL of path a protected one that names only accounts
// that secfile (the reader of key files) also trusts: the account running
// serve, SYSTEM and BUILTIN\Administrators, plus the file's own owner. It
// works on a file that another process has open.
//
// A file whose DACL is already protected, with no inherited entry and only
// allow entries for those SIDs, is left alone. Anything else (an inherited
// entry, Users, Everyone, Authenticated Users, Guests, any other account, a
// deny entry) is replaced by:
//   - the account running serve and SYSTEM, for a normal account, so
//     `icacls` lists exactly two entries; or
//   - SYSTEM and BUILTIN\Administrators when serve itself runs as SYSTEM (a
//     scheduled task or service), so that the administrator who ran `init`
//     keeps access through Administrators, from an elevated prompt.
func tightenFile(path string, _ os.FileInfo) error {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("current user SID: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	if ok, err := daclIsTrusted(path, me.User.Sid, system, admins); err == nil && ok {
		return nil
	}
	sddl := desiredSDDL(me.User.Sid, system, admins)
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

// desiredSDDL is the protected DACL that replaces an untrusted one.
func desiredSDDL(me, system, admins *windows.SID) string {
	sddl := "D:P(A;;FA;;;" + system.String() + ")"
	if me.Equals(system) {
		return sddl + "(A;;FA;;;" + admins.String() + ")"
	}
	return sddl + "(A;;FA;;;" + me.String() + ")"
}

// daclIsTrusted reports whether path has a protected DACL made only of
// allow entries, none inherited, for me, SYSTEM, Administrators or the file's
// owner.
func daclIsTrusted(path string, me, system, admins *windows.SID) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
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
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false, err
	}
	trusted := []*windows.SID{me, system, admins, owner}
	aces, ok := sddlACEs(sd.String())
	if !ok || len(aces) == 0 {
		return false, nil
	}
	for _, ace := range aces {
		f := strings.Split(ace, ";")
		if len(f) < 6 || f[0] != "A" || strings.Contains(f[1], "ID") {
			return false, nil
		}
		sid, err := windows.StringToSid(f[5])
		if err != nil || !sidIn(sid, trusted) {
			return false, nil
		}
	}
	return true, nil
}

func sidIn(sid *windows.SID, set []*windows.SID) bool {
	for _, s := range set {
		if sid.Equals(s) {
			return true
		}
	}
	return false
}

// sddlACEs returns the ACE bodies of the D: part of an SDDL string.
func sddlACEs(sddl string) ([]string, bool) {
	i := strings.Index(sddl, "D:")
	if i < 0 {
		return nil, false
	}
	s := sddl[i+2:]
	if j := strings.Index(s, "S:"); j >= 0 {
		s = s[:j]
	}
	var aces []string
	depth, start := 0, 0
	for k, r := range s {
		switch r {
		case '(':
			if depth == 0 {
				start = k + 1
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, false
			}
			if depth == 0 {
				aces = append(aces, s[start:k])
			}
		}
	}
	return aces, depth == 0
}

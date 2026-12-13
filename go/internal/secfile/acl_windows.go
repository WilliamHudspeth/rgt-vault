//go:build windows

package secfile

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// TightenFile makes the DACL of an existing file a protected one that names
// only the accounts secfile (the reader of key files) trusts as the file's
// owner and trustees: the account running the process, SYSTEM and
// BUILTIN\Administrators. It works on a file that another process has open
// (SQLite's -wal and -shm, a log file being written).
//
// A file whose DACL is already protected, with no inherited entry and only
// allow entries for those SIDs, owned by one of them, is left alone. Anything
// else (an inherited entry, Users, Everyone, Authenticated Users, Guests, any
// other account, a deny entry, an unprotected DACL) is replaced by:
//   - the account running the process and SYSTEM, for a normal account, so
//     `icacls` lists exactly two entries; or
//   - SYSTEM and BUILTIN\Administrators when the process itself runs as SYSTEM
//     (a scheduled task or service), so that the administrator who ran `init`
//     keeps access through Administrators, from an elevated prompt.
//
// The owner cannot be changed here. A file owned by anyone else is an error
// (as secfile refuses it): the owner can always rewrite the DACL.
func TightenFile(path string) error { return tighten(path, false) }

// TightenDir is [TightenFile] for a directory, with the entries marked
// (OI)(CI) so that files made in it later (SQLite creates -wal and -shm
// lazily, log rotation creates new files) inherit the same owner-only access.
// The caller decides which directories are the vault's own: it must not be
// used on a directory shared with other programs.
func TightenDir(dir string) error { return tighten(dir, true) }

func tighten(path string, dir bool) error {
	me, err := currentUserSID()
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
	trusted, owner, err := daclIsTrusted(path, dir, me, system, admins)
	if err == nil && trusted {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(desiredSDDL(me, system, admins, dir))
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
	if owner != nil && !sidIn(owner, []*windows.SID{me, system, admins}) {
		return fmt.Errorf("%s is owned by %s, not by you, SYSTEM or Administrators: take ownership (takeown /f \"%s\")", path, owner, path)
	}
	return nil
}

// desiredSDDL is the protected DACL that replaces an untrusted one. For a
// directory the entries are inheritable by files and subdirectories.
func desiredSDDL(me, system, admins *windows.SID, dir bool) string {
	flags := ""
	if dir {
		flags = "OICI"
	}
	sddl := "D:P(A;" + flags + ";FA;;;" + system.String() + ")"
	if me.Equals(system) {
		return sddl + "(A;" + flags + ";FA;;;" + admins.String() + ")"
	}
	return sddl + "(A;" + flags + ";FA;;;" + me.String() + ")"
}

// daclIsTrusted reads path's security descriptor and applies [aclTrusted].
// It also returns the owner, for the caller's error message.
func daclIsTrusted(path string, dir bool, me, system, admins *windows.SID) (bool, *windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, nil, err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return false, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false, nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false, nil, err
	}
	aces, ok := sddlACEs(sd.String())
	if !ok {
		return false, owner, nil
	}
	return aclTrusted(ctl&windows.SE_DACL_PROTECTED != 0, owner, aces, []*windows.SID{me, system, admins}, dir), owner, nil
}

// aclTrusted: the DACL is protected, the owner is one of trusted, and every
// ACE is an allow entry, not inherited, for one of trusted (and there is at
// least one). For a directory (inherit) every entry must also apply to the
// directory itself and be inherited by its files and subdirectories, so that
// files made later get the same access.
func aclTrusted(protected bool, owner *windows.SID, aces []string, trusted []*windows.SID, inherit bool) bool {
	if !protected || owner == nil || !sidIn(owner, trusted) || len(aces) == 0 {
		return false
	}
	for _, ace := range aces {
		f := strings.Split(ace, ";")
		if len(f) < 6 || f[0] != "A" || strings.Contains(f[1], "ID") {
			return false
		}
		if inherit && (!strings.Contains(f[1], "OI") || !strings.Contains(f[1], "CI") ||
			strings.Contains(f[1], "IO") || strings.Contains(f[1], "NP")) {
			return false
		}
		sid, err := windows.StringToSid(f[5])
		if err != nil || !sidIn(sid, trusted) {
			return false
		}
	}
	return true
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

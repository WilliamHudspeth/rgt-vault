//go:build windows

package secfile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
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
func TightenFile(path string) error { return tighten(path, false, false, false) }

// TightenDir is [TightenFile] for a directory, with the entries marked
// (OI)(CI) so that files made in it later (SQLite creates -wal and -shm
// lazily, log rotation creates new files) inherit the same owner-only access.
// The caller decides which directories are the vault's own: it must not be
// used on a directory shared with other programs. Windows also passes the
// new inheritable entries to the files and folders already in it that
// inherit (not across junctions); a child with a protected DACL keeps its own.
func TightenDir(dir string) error { return tighten(dir, true, false, false) }

// RepairACL replaces the DACL of path (a file; a directory gets inheritable
// entries) with exactly the protected owner-only one, dropping every entry
// that was there, explicit or inherited, even when it names only accounts
// [TightenFile] would keep. With forSystemService the entries are SYSTEM and
// BUILTIN\Administrators, whoever runs the command: the layout for a file
// that a service running as SYSTEM reads and the administrator who made it
// must still reach (RGT-551). The owner is then made Administrators in the
// same call (SYSTEM refuses a file owned by anyone else): an elevated prompt
// can; from any other the call fails, changes nothing and says so. Without
// forSystemService the owner is not changed: a file owned by an account other
// than you, SYSTEM or Administrators is an error after the ACL is replaced,
// as for [TightenFile].
func RepairACL(path string, forSystemService bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return tighten(path, fi.IsDir(), true, forSystemService)
}

// openForACL opens path for reading and changing its DACL (and, with
// writeOwner, its owner), without following a reparse point and without
// asking for data access, so that it also works on a file that another
// process has open. A reparse point or a file with more than one hard link is
// refused: the ACL is then set on the handle that was checked, and never on
// another name's file.
func openForACL(path string, writeOwner bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access := uint32(windows.READ_CONTROL | windows.WRITE_DAC)
	if writeOwner {
		access |= windows.WRITE_OWNER
	}
	h, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, fmt.Errorf("restricting the ACL of %s: %w (if it is owned by another account, an elevated prompt can take ownership: takeown /a /f \"%s\")", path, err, path)
		}
		return 0, fmt.Errorf("restricting the ACL of %s: %w", path, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, insecure("%s is a reparse point (symlink or junction): refusing to change the ACL of what it points to", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return 0, insecure("%s has %d hard links: changing its ACL would change the ACL of every name (copy it to a new file)", path, info.NumberOfLinks)
	}
	return h, nil
}

func tighten(path string, dir, force, forSystemService bool) error {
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
	layoutMe := me
	if forSystemService {
		layoutMe = system // the layout of a file that SYSTEM reads: SYSTEM and Administrators
	}
	h, err := openForACL(path, false)
	if err != nil {
		return err
	}
	facts := readFacts(h, dir, layoutMe, system, admins)
	plan := planTighten(facts, force, forSystemService, me.String(), system.String(), admins.String())
	if plan.SetOwner {
		// WRITE_OWNER is only asked for when the owner has to change.
		_ = windows.CloseHandle(h)
		if h, err = openForACL(path, true); err != nil {
			return fmt.Errorf("%w: the owner of %s must become Administrators and cannot be changed by this account; %v", errNeedElevation, path, err)
		}
	}
	defer windows.CloseHandle(h)
	if !plan.Rewrite && !plan.SetOwner {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(desiredSDDL(layoutMe, system, admins, dir))
	if err != nil {
		return fmt.Errorf("build DACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("build DACL: %w", err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var newOwner *windows.SID
	if plan.SetOwner {
		info |= windows.OWNER_SECURITY_INFORMATION
		newOwner = admins
	}
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, newOwner, nil, dacl, nil)
	runtime.KeepAlive(sd)
	if err != nil {
		if plan.SetOwner {
			return fmt.Errorf("%w: setting the owner of %s to Administrators failed: %v", errNeedElevation, path, err)
		}
		return fmt.Errorf("restricting the ACL of %s: %w", path, err)
	}
	if plan.OwnerBad {
		return fmt.Errorf("%s is owned by %s, not by you, SYSTEM or Administrators; its owner can always change the ACL back. "+
			"From an elevated prompt take ownership (takeown /a /f \"%s\", which makes Administrators the owner; without /a it is you, which a service running as SYSTEM does not accept) and run this again",
			path, ownerText(facts.Owner), path)
	}
	return nil
}

// ownerText names an owner SID for a message.
func ownerText(sid string) string {
	if sid == "" {
		return "an account that cannot be read"
	}
	if s, err := windows.StringToSid(sid); err == nil {
		return accountName(s)
	}
	return sid
}

// readFacts reads the owner and DACL of the open handle. The owner is read
// first and kept whatever the DACL is.
func readFacts(h windows.Handle, dir bool, me, system, admins *windows.SID) aclFacts {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return aclFacts{}
	}
	var ownerText string
	owner, _, ownerErr := sd.Owner()
	if ownerErr == nil && owner != nil {
		ownerText = owner.String()
	} else if ownerErr == nil {
		ownerErr = errors.New("no owner")
	}
	ctl, _, ctlErr := sd.Control()
	dacl, _, daclErr := sd.DACL()
	if ctlErr != nil && daclErr == nil {
		daclErr = ctlErr
	}
	return buildFacts(ownerText, ownerErr, dacl != nil, daclErr, ctl&windows.SE_DACL_PROTECTED != 0, func() bool {
		aces, ok := sddlACEs(sd.String())
		return ok && aclTrusted(true, owner, aces, []*windows.SID{me, system, admins}, dir)
	})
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

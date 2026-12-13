//go:build windows

package secfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

// Access-mask bits (winnt.h). For a directory FILE_ADD_FILE is FILE_WRITE_DATA
// (0x2) and FILE_DELETE_CHILD is 0x40.
const (
	rightAddFile     = 0x00000002
	rightAppendData  = 0x00000004
	rightDeleteChild = 0x00000040
	rightDelete      = 0x00010000
	rightWriteDAC    = 0x00040000
	rightWriteOwner  = 0x00080000
	rightGenericAll  = 0x10000000
	rightGenericWrt  = 0x40000000

	// who can remove or replace what is in the directory itself
	dirWriteMask = rightAddFile | rightDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner | rightGenericAll | rightGenericWrt
	// who can delete, rename or re-permission the directory (an ancestor):
	// creating files or folders inside it (C:\ProgramData lets Users do so)
	// does not matter
	ancestorWriteMask = rightDeleteChild | rightDelete | rightWriteDAC | rightWriteOwner | rightGenericAll
	// who can delete the freeze file, or take it over: what an entry that
	// files in the directory inherit (object-inherit, also when it is
	// inherit-only) gives on the file made later
	fileRemoveMask = rightDelete | rightWriteDAC | rightWriteOwner | rightGenericAll
	// who can also change what is IN the file (a state file whose content is
	// trusted): fileRemoveMask plus writing and appending data
	fileWriteMask = fileRemoveMask | rightAddFile | rightAppendData | rightGenericWrt
)

// CheckProtectedDir checks that dir (a freeze-file directory, say) cannot be
// written by anyone except the account running the process, SYSTEM,
// BUILTIN\Administrators and TrustedInstaller (RGT-553). It is [CheckDir]
// (a real directory, not a reparse point) plus, for dir and every ancestor up
// to the volume root:
//   - the owner must be one of those accounts (an owner can always rewrite
//     the ACL);
//   - no allow entry that applies to the directory, for any other account,
//     may grant (dir) adding files, deleting the files in it, deleting it,
//     changing its ACL or owner, or (ancestors) deleting, renaming it,
//     changing its ACL or owner;
//   - for dir itself, no allow entry that files made in it inherit
//     (object-inherit, also inherit-only) may let another account delete a
//     file, change its ACL or owner: the freeze file made later carries it;
//   - conditional allow entries count as allow entries (the condition is not
//     evaluated).
//
// Deny entries are ignored: they cannot be relied on. The freeze file itself
// is checked by [CheckProtectedFile].
func CheckProtectedDir(dir string) error {
	if err := CheckDir(dir); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	resolved, err := RealPath(abs)
	if err != nil {
		return fmt.Errorf("directory %s: %w", dir, err)
	}
	trusted, err := protectedDirTrusted()
	if err != nil {
		return insecure("directory %s: %v", resolved, err)
	}
	for d, mask, fileMask := resolved, uint32(dirWriteMask), uint32(fileRemoveMask); ; mask, fileMask = ancestorWriteMask, 0 {
		if err := checkDirACL(d, mask, fileMask, d == resolved, trusted); err != nil {
			return err
		}
		parent := filepath.Dir(d)
		if parent == d {
			return nil
		}
		d = parent
	}
}

// protectedDirTrusted adds TrustedInstaller and CREATOR OWNER (entries for
// it only describe what the creator of a child gets) to the trust set.
func protectedDirTrusted() ([]*windows.SID, error) {
	trusted, err := trustedSIDs()
	if err != nil {
		return nil, err
	}
	for _, s := range []string{
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // NT SERVICE\TrustedInstaller
		"S-1-3-0", // CREATOR OWNER
	} {
		sid, err := windows.StringToSid(s)
		if err != nil {
			return nil, err
		}
		trusted = append(trusted, sid)
	}
	return trusted, nil
}

func checkDirACL(dir string, mask, fileMask uint32, leaf bool, trusted []*windows.SID) error {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return insecure("directory %s: cannot read its ACL (%v)", dir, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		owner = nil
	}
	dacl, _, err := sd.DACL()
	return evalDirACL("directory", dir, owner, dacl != nil, err, sd.String(), mask, fileMask, leaf, trusted)
}

// evalDirACL applies the owner and DACL rules to what checkDirACL read.
func evalDirACL(kind, dir string, owner *windows.SID, hasDACL bool, daclErr error, sddl string, mask, fileMask uint32, leaf bool, trusted []*windows.SID) error {
	fix := ""
	if leaf {
		fix = fmt.Sprintf(": restrict it, for example icacls \"%s\" /inheritance:r /grant:r \"*S-1-5-32-544:(OI)(CI)F\" \"*S-1-5-18:(OI)(CI)F\"", dir)
	}
	if owner == nil {
		return insecure("%s %s: cannot read its owner", kind, dir)
	}
	if !isTrusted(owner, trusted) {
		return insecure("%s %s is owned by %s, who can always change its ACL and so delete the freeze file%s", kind, dir, accountName(owner), fix)
	}
	if daclErr != nil {
		return insecure("%s %s has no readable DACL%s", kind, dir, fix)
	}
	if !hasDACL {
		return insecure("%s %s has a NULL DACL (everyone has full access)%s", kind, dir, fix)
	}
	aces, err := daclACEs(sddl)
	if err != nil {
		return insecure("%s %s: cannot parse its DACL (%v)", kind, dir, err)
	}
	for _, ace := range aces {
		who, err := writerACE(ace, mask, fileMask, trusted)
		if err != nil {
			return insecure("%s %s: %v", kind, dir, err)
		}
		if who != "" {
			return insecure("%s %s lets %s write to it (delete files, add files, or change its ACL)%s", kind, dir, who, fix)
		}
	}
	return nil
}

// CheckProtectedFile checks an existing freeze file (RGT-553): its owner must
// be you, SYSTEM, Administrators or TrustedInstaller, and no allow entry may
// let another account delete it or change its ACL or owner. A missing file
// is fine.
func CheckProtectedFile(path string) error {
	return checkProtectedFile(path, "freeze file", fileRemoveMask)
}

// CheckWriteProtectedFile is [CheckProtectedFile] for a file whose CONTENT is
// trusted (the TOTP replay state): on top of deleting it and changing its ACL
// or owner, no allow entry may let another account write or append to it
// (FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_WRITE). A missing file is fine.
// Reading is not checked: the content is a counter and a short fingerprint.
func CheckWriteProtectedFile(path string) error {
	return checkProtectedFile(path, "state file", fileWriteMask)
}

func checkProtectedFile(path, kind string, mask uint32) error {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return insecure("%s: %v", path, err)
	}
	trusted, err := protectedDirTrusted()
	if err != nil {
		return insecure("%s: %v", path, err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return insecure("%s: cannot read its ACL (%v)", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		owner = nil
	}
	dacl, _, err := sd.DACL()
	return evalDirACL(kind, path, owner, dacl != nil, err, sd.String(), mask, 0, false, trusted)
}

// writerACE returns the account an ACE gives access that matters to, or ""
// if the ACE grants none. mask is what matters for the directory itself and
// fileMask what matters for the files made in it (0: ignore them). Deny and
// audit entries are skipped; allow entries, conditional ones included, and
// any type this code does not know are examined (an unknown type is an
// error). An inherit-only entry does not apply to the directory itself
// but, when files inherit it (OI), it applies to the files.
func writerACE(ace string, mask, fileMask uint32, trusted []*windows.SID) (string, error) {
	f := strings.Split(ace, ";")
	if len(f) < 6 {
		return "", fmt.Errorf("unparseable ACE %q", ace)
	}
	switch f[0] {
	case "A", "XA", "ZA", "OA":
	case "D", "OD", "XD", "AU", "AL", "OU", "OL", "ML", "SP", "XU", "RA", "TL", "SI", "PA", "PS":
		return "", nil // deny, audit, alarm, label, policy entries
	default:
		return "", fmt.Errorf("unsupported ACE type %q in %q", f[0], ace)
	}
	var applies uint32
	if !strings.Contains(f[1], "IO") {
		applies |= mask
	}
	if strings.Contains(f[1], "OI") {
		applies |= fileMask
	}
	if applies == 0 {
		return "", nil
	}
	rights, err := sddlRights(f[2])
	if err != nil {
		return "", fmt.Errorf("ACE %q: %v", ace, err)
	}
	if rights&applies == 0 {
		return "", nil
	}
	sid, err := windows.StringToSid(f[5])
	if err != nil {
		return "", fmt.Errorf("ACE for unknown SID %q", f[5])
	}
	if isTrusted(sid, trusted) {
		return "", nil
	}
	return accountName(sid) + " (" + f[5] + ")", nil
}

// sddlRightNames maps the SDDL rights mnemonics to access-mask bits.
var sddlRightNames = map[string]uint32{
	"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000,
	"RC": 0x00020000, "SD": 0x00010000, "WD": 0x00040000, "WO": 0x00080000,
	"FA": 0x001f01ff, "FR": 0x00120089, "FW": 0x00120116, "FX": 0x001200a0,
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
	"KA": 0x000f003f, "KR": 0x00020019, "KW": 0x00020006, "KX": 0x00020019,
}

// sddlRights parses the rights field of an ACE: a hex number (0x...) or a
// run of two-letter mnemonics.
func sddlRights(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, err := strconv.ParseUint(s[2:], 16, 32)
		if err != nil {
			return 0, fmt.Errorf("bad rights %q", s)
		}
		return uint32(v), nil
	}
	var out uint32
	for i := 0; i < len(s); i += 2 {
		if i+2 > len(s) {
			return 0, fmt.Errorf("bad rights %q", s)
		}
		v, ok := sddlRightNames[s[i:i+2]]
		if !ok {
			return 0, fmt.Errorf("unknown right %q in %q", s[i:i+2], s)
		}
		out |= v
	}
	return out, nil
}

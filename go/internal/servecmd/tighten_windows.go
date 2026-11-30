//go:build windows

package servecmd

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// tightenFile replaces the DACL of path with a protected one that grants
// full access to the current user and SYSTEM only. "Protected" removes every
// inherited entry (the profile's Administrators, other users, ...), so
// `icacls` lists exactly two entries. It is idempotent and is applied on
// every start, so a token file that was copied in with a looser ACL is
// repaired. It works on a file that another process has open.
func tightenFile(path string, _ os.FileInfo) error {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("current user SID: %w", err)
	}
	sddl := "D:P(A;;FA;;;" + me.User.Sid.String() + ")"
	if !me.User.Sid.IsWellKnown(windows.WinLocalSystemSid) { // a SYSTEM service: one entry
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

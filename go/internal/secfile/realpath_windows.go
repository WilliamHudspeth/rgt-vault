//go:build windows

package secfile

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// RealPath returns the canonical path of the existing directory or file
// path, as the file system has it: symlinks and junctions resolved, long
// names, and the drive of a `subst` or a mapped drive replaced by the
// directory it stands for (filepath.EvalSymlinks does not do the last,
// so a check of the ancestors of X:\sub would walk X:\ and miss a folder
// above the real location that another user can rename; RGT-553 review).
func RealPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	name, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return "", err
	}
	// Access 0 is enough to ask for the final path; backup semantics opens a
	// directory; following a reparse point is the point.
	h, err := windows.CreateFile(name, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", path, err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", path, err)
		}
		if int(n) < len(buf) {
			return trimExtendedPrefix(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n+1)
	}
}

// trimExtendedPrefix turns \\?\C:\x into C:\x and \\?\UNC\srv\share into \\srv\share.
func trimExtendedPrefix(p string) string {
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		return `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`):
		return p[len(`\\?\`):]
	}
	return p
}

//go:build windows

package secfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// OpenNoReparse opens an existing file that is NOT secret (a public key) for
// reading, without following a reparse point at the last component:
// FILE_FLAG_OPEN_REPARSE_POINT opens the link itself and the handle's
// attributes refuse it, as [OpenSecret] does (checkAttributes, the same rule),
// so a symlink or junction swapped in after the path was resolved is refused.
// A directory is refused too. There is no ACL check: a public file may be
// readable by anyone.
func OpenNoReparse(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING,
		// BACKUP_SEMANTICS lets a directory be opened, so that it is refused
		// by checkAttributes with its own text, not as "Access is denied".
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	// Hard links do not matter for a public file: pass the one link it has.
	if err := checkAttributes(abs, info.FileAttributes, 1); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), abs), nil
}

//go:build !unix

package secfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// ResolveLinks resolves symlinks like filepath.EvalSymlinks, the resolution
// [CheckDir] has always used here (the checks of #95 that need the canonical
// path of a subst or mapped drive call [RealPath] themselves). Windows refuses
// a reparse point in the secret file itself and in its directory (see
// [CheckDir]); there is no per-hop owner check.
func ResolveLinks(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// CheckEntryDir checks the folder of the resolved file path.
func CheckEntryDir(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	return CheckDir(filepath.Dir(path))
}

// checkNewDirParent: on this platform the parent is judged like any folder.
func checkNewDirParent(parent, target string) error {
	if err := CheckDir(parent); err != nil {
		return fmt.Errorf("cannot create %s: %w", target, err)
	}
	return nil
}

// CheckNewEntryDir: on this platform the folder is judged like any folder.
func CheckNewEntryDir(dir string) error { return CheckCreatable(dir) }

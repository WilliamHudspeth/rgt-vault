//go:build !linux

package providers

import (
	"errors"
	"os"
	"runtime"
)

// Only Linux has the tmpfs detection (statfs magic) and the lock-based
// liveness this needs; elsewhere the provider uses the blob directory, with
// the warning, and a stale directory is judged by age alone.
func platformScratchBaseOK(string) error {
	return errors.New("tmpfs detection is not implemented on " + runtime.GOOS)
}

const scratchLocksSupported = false

const openNoFollow = 0

// flockTry: no lock is taken; the owner proceeds (nothing sweeps by lock here).
func flockTry(*os.File) (bool, error) { return true, nil }

func ownedByUs(os.FileInfo) bool { return true }

func checkPrivateMode(fi os.FileInfo) error {
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		return errors.New("scratch directory is not 0700")
	}
	return nil
}

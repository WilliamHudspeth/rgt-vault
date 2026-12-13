//go:build !linux

package providers

import (
	"errors"
	"os"
	"runtime"
)

// Only Linux has the tmpfs detection (statfs magic) this needs; elsewhere the
// provider uses the blob directory, with the warning.
func platformScratchBaseOK(string) error {
	return errors.New("tmpfs detection is not implemented on " + runtime.GOOS)
}

func ownedByUs(os.FileInfo) bool { return true }

// processAlive is unknown here: the sweep falls back to the age rule.
func processAlive(int) bool { return true }

func checkPrivateMode(fi os.FileInfo) error {
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		return errors.New("scratch directory is not 0700")
	}
	return nil
}

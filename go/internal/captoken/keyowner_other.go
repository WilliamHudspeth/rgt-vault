//go:build !unix

package captoken

import "os"

// checkKeyOwner is a no-op where file ownership is not a uid (Windows).
func checkKeyOwner(os.FileInfo) error { return nil }

// openKeyNoFollow opens a resolved key file (Windows: see secfile for reparse points).
func openKeyNoFollow(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- operator-supplied key path
}

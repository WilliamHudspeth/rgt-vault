//go:build !unix && !windows

package captoken

import "os"

// openKeyNoFollow opens a resolved key file.
func openKeyNoFollow(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- operator-supplied key path
}

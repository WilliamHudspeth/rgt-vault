//go:build !windows

package secfile

import "path/filepath"

// RealPath returns path with symlinks resolved and made absolute.
func RealPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

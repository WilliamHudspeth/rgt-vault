//go:build !windows

package auth

import (
	"errors"
	"os"
)

// writeTempSecret writes data to a new fsynced 0600 temp file in dir (name
// starting with prefix) and returns its path.
func writeTempSecret(dir, prefix string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, prefix+"*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	discard := func(err error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return discard(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return discard(err)
	}
	if err := tmp.Sync(); err != nil {
		return discard(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// writeSecretFile writes data to path with mode 0600.
func writeSecretFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

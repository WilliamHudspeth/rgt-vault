//go:build windows

package auth

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// On Windows a file made with os.CreateTemp or os.WriteFile(…, 0600) inherits
// the directory's ACL (SYSTEM, Administrators, the user). The token store and
// token files are made by package secfile instead, which sets a protected
// DACL for the current user and SYSTEM only at creation time (RGT-541).

// writeTempSecret writes data to a new fsynced temp file in dir (name starting
// with prefix) with an owner+SYSTEM DACL and returns its path.
func writeTempSecret(dir, prefix string, data []byte) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	name := filepath.Join(dir, prefix+hex.EncodeToString(rnd[:]))
	if err := secfile.CreateSecret(name, data); err != nil {
		return "", err
	}
	return name, nil
}

// writeSecretFile writes data to path, replacing any file there, with an
// owner+SYSTEM DACL.
func writeSecretFile(path string, data []byte) error {
	return secfile.ReplaceSecret(path, data)
}

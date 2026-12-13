//go:build windows

package logging

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

func openLogFileOS(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	// A directory made here is owner-only and its files inherit that; an
	// existing one (C:\ProgramData\rgt-vault, made by the install script) is
	// left as it is.
	if err := secfile.MkdirAllPrivate(dir); err != nil {
		return nil, fmt.Errorf("logging: create log directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("logging: log path must not be a symlink")
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("logging: log path must be a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("logging: stat log file: %w", err)
	}

	// Windows has no modes: a new log file is created with a protected
	// owner+SYSTEM DACL, and an existing one (made by an older version, or
	// with the folder's ACL) is restricted to the same (RGT-550).
	if err := secfile.CreateEmpty(path); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("logging: create log file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("logging: open log file: %w", err)
	}
	if err := secfile.TightenFile(path); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("logging: restrict log file to its owner: %w", err)
	}
	return f, nil
}

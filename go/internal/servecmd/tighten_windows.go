//go:build windows

package servecmd

import (
	"os"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// tightenFile makes the DACL of path a protected one that names only the
// accounts secfile (the reader of key files) trusts as the file's owner and
// trustees: the account running serve, SYSTEM and BUILTIN\Administrators. The
// rules (and the SYSTEM-runs-serve case) are in secfile.TightenFile, which the
// database and log files use too (RGT-550).
func tightenFile(path string, _ os.FileInfo) error { return secfile.TightenFile(path) }

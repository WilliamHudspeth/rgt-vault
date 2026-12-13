//go:build windows

package captoken

import (
	"os"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// openKeyNoFollow opens an already resolved public key file without following
// a reparse point that appears at the last component after the resolution:
// secfile.OpenNoReparse, the opener behind secfile's own reparse-point rule.
func openKeyNoFollow(path string) (*os.File, error) { return secfile.OpenNoReparse(path) }

package servecmd

import (
	"os"
	"testing"
)

// Tests that run `serve` in-process must not harden the test binary (RGT-514):
// lowering RLIMIT_CORE's hard limit cannot be undone, and the helper processes
// of the hardening tests start from limits they set themselves. The hardening
// tests call applyMemoryHardening directly, and cmd/rgt-vault's end-to-end test
// runs the real binary.
func TestMain(m *testing.M) {
	hardenProcess = func(bool) hardeningReport { return hardeningReport{} }
	os.Exit(m.Run())
}

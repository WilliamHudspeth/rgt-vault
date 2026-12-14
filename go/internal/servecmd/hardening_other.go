//go:build !linux

package servecmd

// applyMemoryHardening is not implemented off Linux: see hardening.go for why
// macOS PT_DENY_ATTACH is deliberately not used and what Windows lacks.
func applyMemoryHardening(optOut bool) hardeningReport {
	if optOut {
		return hardeningReport{OptedOut: true}
	}
	return hardeningReport{Unsupported: true}
}

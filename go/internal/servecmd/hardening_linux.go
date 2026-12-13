//go:build linux

package servecmd

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// applyMemoryHardening switches the hardening on unless optOut. See
// hardening.go for what it does and does not do.
func applyMemoryHardening(optOut bool) hardeningReport {
	if optOut {
		return hardeningReport{OptedOut: true}
	}
	var r hardeningReport
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		r.Problems = append(r.Problems, fmt.Sprintf("prctl(PR_SET_DUMPABLE, 0): %v", err))
	} else {
		r.Applied = append(r.Applied, "PR_SET_DUMPABLE=0")
	}
	switch applied, err := limitCoreDumps(); {
	case err != nil:
		r.Problems = append(r.Problems, fmt.Sprintf("RLIMIT_CORE: %v", err))
	case applied:
		r.Applied = append(r.Applied, "RLIMIT_CORE=1")
	default:
		r.Applied = append(r.Applied, "RLIMIT_CORE already <=1")
	}
	return r
}

// limitCoreDumps lowers the soft and hard RLIMIT_CORE to 1 byte. Lowering is
// always allowed; a limit that is already 0 or 1 (systemd LimitCORE=0) is left
// alone, because raising a hard limit would need privilege and 0 is as good
// once the process is not dumpable. It reports whether it changed the limit.
func limitCoreDumps() (bool, error) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return false, err
	}
	if lim.Cur <= 1 && lim.Max <= 1 {
		return false, nil
	}
	if lim.Cur > 1 {
		lim.Cur = 1
	}
	if lim.Max > 1 {
		lim.Max = 1
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return false, err
	}
	return true, nil
}

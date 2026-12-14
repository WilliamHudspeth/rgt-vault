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
	switch lim, err := limitCoreDumps(); {
	case err != nil:
		r.Problems = append(r.Problems, fmt.Sprintf("RLIMIT_CORE: %v", err))
	case lim.Max == 0:
		// The unit (or a parent) set a hard limit of 0: it cannot be raised
		// back to 1, so the soft limit stays 0. A core_pattern that pipes to a
		// handler ignores 0, which is why the units use LimitCORE=1.
		r.Problems = append(r.Problems, "RLIMIT_CORE hard limit is 0 and cannot be raised to 1: a core_pattern that pipes to a handler (apport, systemd-coredump) ignores 0 (dumpable=0 still stops a dump); use LimitCORE=1")
	default:
		r.Applied = append(r.Applied, fmt.Sprintf("RLIMIT_CORE=%d/%d (soft/hard)", lim.Cur, lim.Max))
	}
	return r
}

// limitCoreDumps sets the soft and the hard RLIMIT_CORE to 1 byte and returns
// the limit that is in force afterwards. 1, not 0: a core_pattern that pipes to
// a handler honours a limit of 1 but ignores 0, and a file dump needs at least
// a page. Both limits are set (the soft one is what the kernel checks, and a
// child started later inherits it; a soft 0 with a hard 1 would still dump on
// a piped pattern). When the hard limit is already 0 nothing can be raised
// without privilege and the limit stays as it is (the caller reports it).
func limitCoreDumps() (unix.Rlimit, error) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return lim, err
	}
	if lim.Max == 0 {
		return lim, nil
	}
	lim = unix.Rlimit{Cur: 1, Max: 1}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return lim, err
	}
	return lim, nil
}

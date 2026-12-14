package servecmd

import (
	"fmt"
	"strings"
)

// Process memory hardening of `serve` (RGT-514).
//
// While the vault is open, the DEK, the KEK, the master secret and the
// plaintext of leased secrets sit in this process's memory. Two ways to read
// that memory without breaking into the process are closed here, on Linux:
//
//   - A core dump (a crash, or SIGQUIT) writes the whole address space to a
//     file or hands it to a crash handler such as apport or systemd-coredump.
//   - A process of the same user can open /proc/<pid>/mem, or ptrace-attach,
//     and read it. Yama's ptrace_scope=1 only stops attaching to a non-child;
//     /proc/<pid>/mem needs the same check and gets the same answer for a
//     parent, and ptrace_scope=0 (older distributions) allows everyone.
//
// prctl(PR_SET_DUMPABLE, 0) closes both: the kernel then refuses core dumps
// of the process (fs.suid_dumpable does not override it: that setting only
// decides what a process gets at exec or a credential change), and the access checks behind /proc/<pid>/mem,
// /proc/<pid>/environ, ptrace and process_vm_readv demand CAP_SYS_PTRACE
// instead of "same uid". RLIMIT_CORE, soft AND hard, is lowered to 1 byte as a
// second line (children inherit it, and a soft limit of 0 would still dump on a
// piped pattern): 0 would not do (a core_pattern that pipes to a handler ignores a limit of 0
// but honours 1, and a file dump needs at least a page).
//
// What it does NOT do: it does not protect against root, against a debugger
// the operator starts as root, against a swap file or hibernation image (see
// MemorySwapMax= in deploy/rgt-vault-go.service), or against a process that
// is already running as the same uid and can re-exec this binary's parent.
// Hardening is off in children: an exec resets the dumpable flag, so a hook or
// helper process started later is an ordinary process again.
//
// Debugging: dlv, gdb and strace -p need the process to be dumpable, as do
// `gcore` and the kernel core dump you may want after a crash. The operator
// opts out with --no-memory-hardening or RGT_VAULT_NO_MEMORY_HARDENING=1; that
// is logged as a WARNING on every start.
//
// macOS: PT_DENY_ATTACH exists but is not used. It kills the process with
// SIGSEGV when a debugger attaches, it is a debugger-detection trick that
// anti-malware tools flag, and it does not stop a core dump or task_for_pid by
// root. Windows: there is no per-process switch with the same effect for a
// same-user reader (the DACL of the process object is the closest, and it is
// not implemented). Neither is verified here; docs/guides/security-hardening.md
// lists them as not implemented.

// EnvNoMemoryHardening is the environment variable that opts out of the
// hardening, like --no-memory-hardening. Any of 1, true, yes or on (case
// insensitive) turns it on.
const EnvNoMemoryHardening = "RGT_VAULT_NO_MEMORY_HARDENING"

func envTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// hardenProcess is applyMemoryHardening; a test seam, so that the many tests
// that call Run in-process do not lower the limits and the dumpable flag of the
// test binary itself (which would also stop its helper processes from raising
// the limits they need).
var hardenProcess = applyMemoryHardening

// hardeningReport is what applyMemoryHardening did, for the log.
type hardeningReport struct {
	// Applied lists what was switched on, for example "PR_SET_DUMPABLE=0".
	Applied []string
	// Problems are steps that failed; the daemon keeps running (a hardening
	// that cannot be applied, say in a seccomp sandbox that forbids prctl,
	// must not stop the service from starting) but the log says so.
	Problems []string
	// OptedOut is true when the operator turned the hardening off.
	OptedOut bool
	// Unsupported is true on a platform with no implementation.
	Unsupported bool
}

// logHardening writes the report. The opt-out and any failure are WARNINGs.
func logHardening(logf func(format string, args ...any), r hardeningReport) {
	switch {
	case r.OptedOut:
		logf("WARNING: memory hardening is OFF (--no-memory-hardening / %s): this process can be core-dumped and read or "+
			"attached to by any process of the same user (/proc/PID/mem, ptrace, gcore). Use it for debugging only", EnvNoMemoryHardening)
	case r.Unsupported:
		logf("NOTE: memory hardening (no core dumps, no same-user memory reads) is implemented on Linux only; this platform has none")
	default:
		if len(r.Applied) > 0 {
			logf("memory hardening on: %s (opt out for debugging with --no-memory-hardening)", strings.Join(r.Applied, ", "))
		}
	}
	for _, p := range r.Problems {
		logf("WARNING: memory hardening incomplete: %s", p)
	}
}

func (r hardeningReport) String() string {
	return fmt.Sprintf("applied=%v problems=%v optedOut=%v unsupported=%v", r.Applied, r.Problems, r.OptedOut, r.Unsupported)
}

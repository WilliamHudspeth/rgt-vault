//go:build linux

package servecmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// RGT-514. The helper process below applies the hardening exactly as Run does
// and then exercises what serve needs afterwards: reading /proc/self, opening
// a 0600 credential-like file, creating and appending a log file and watching
// a freeze file. The parent plays the same-uid attacker: it tries to open
// /proc/<pid>/mem and /proc/<pid>/environ and to ptrace-attach. The control
// runs the same child with the opt-out, so a pass cannot be an artefact of a
// sandbox that blocks every such access.

const helperEnv = "RGT_TEST_HARDENING_HELPER" // "on" or "off"

func TestHardeningHelperProcess(t *testing.T) {
	mode := os.Getenv(helperEnv)
	if mode == "" {
		t.Skip("helper process of TestHardenedProcessCannotBeReadBySameUID")
	}
	rep := applyMemoryHardening(mode == "off")
	fail := func(format string, a ...any) {
		fmt.Printf("HELPER-FAIL "+format+"\n", a...)
		os.Exit(3)
	}
	if mode == "on" && len(rep.Problems) != 0 {
		fail("problems: %v", rep.Problems)
	}

	// What serve does after the hardening must still work with dumpable=0.
	dir := os.Getenv("HELPER_DIR")
	for _, p := range []string{"/proc/self/exe", "/proc/self/cwd"} {
		if _, err := os.Readlink(p); err != nil {
			fail("readlink %s: %v", p, err)
		}
	}
	for _, p := range []string{"/proc/self/status", "/proc/self/limits", "/proc/self/cgroup", "/proc/self/maps"} {
		if _, err := os.ReadFile(p); err != nil {
			fail("read %s: %v", p, err)
		}
	}
	if _, err := os.ReadDir("/proc/self/fd"); err != nil {
		fail("list /proc/self/fd: %v", err)
	}
	cred := filepath.Join(dir, "credential")
	if b, err := os.ReadFile(cred); err != nil || string(b) != "credential-bytes" {
		fail("credential file: %q %v", b, err)
	}
	logf := filepath.Join(dir, "serve.log")
	f, err := os.OpenFile(logf, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fail("log file: %v", err)
	}
	if _, err := f.WriteString("line\n"); err != nil {
		fail("log write: %v", err)
	}
	_ = f.Close()
	if _, err := os.Stat(filepath.Join(dir, "freeze")); !errors.Is(err, os.ErrNotExist) {
		fail("freeze stat: %v", err)
	}
	fmt.Println("READY")
	_, _ = io.Copy(io.Discard, os.Stdin) // stay alive until the parent closes stdin
}

type helper struct {
	cmd *exec.Cmd
	in  io.WriteCloser
}

func startHelper(t *testing.T, mode, dir string) *helper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardeningHelperProcess$", "-test.v")
	cmd.Env = append(os.Environ(), helperEnv+"="+mode, "HELPER_DIR="+dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &helper{cmd: cmd, in: in}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			l := sc.Text()
			if l == "READY" || strings.HasPrefix(l, "HELPER-FAIL") {
				ready <- l
				break
			}
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	select {
	case l := <-ready:
		if l != "READY" {
			t.Fatalf("helper (%s): %s", mode, l)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("helper (%s) did not become ready", mode)
	}
	return h
}

func (h *helper) pid() int { return h.cmd.Process.Pid }

// procOwner returns the owner uid of /proc/<pid>/environ: root while the
// process is not dumpable. (The /proc/<pid> directory itself stays owned by the
// process's user, the kernel only changes the files inside.)
func procOwner(t *testing.T, pid int) uint32 {
	t.Helper()
	fi, err := os.Stat(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Uid
}

// tryPtrace attaches to pid from a locked OS thread and detaches again.
func tryPtrace(pid int) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := unix.PtraceAttach(pid); err != nil {
			errc <- err
			return
		}
		var ws unix.WaitStatus
		if _, err := unix.Wait4(pid, &ws, 0, nil); err != nil {
			errc <- err
			return
		}
		errc <- unix.PtraceDetach(pid)
	}()
	return <-errc
}

func coreLimit(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "Max core file size") {
			return strings.Join(strings.Fields(l)[4:], " ")
		}
	}
	t.Fatalf("no core limit line in %s", b)
	return ""
}

func TestHardenedProcessCannotBeReadBySameUID(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the same-uid checks this test is about")
	}
	if testing.Short() {
		t.Skip("starts child processes")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "credential"), []byte("credential-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Control: with the opt-out the same child IS readable and attachable by
	// its parent. If it is not (a sandbox, yama ptrace_scope=3, seccomp), the
	// hardened half would pass for the wrong reason.
	ctl := startHelper(t, "off", dir)
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", ctl.pid()))
	if err != nil {
		t.Skipf("control: the parent cannot open /proc/PID/mem of a normal child here (%v): the test cannot tell", err)
	}
	_ = mem.Close()
	if err := tryPtrace(ctl.pid()); err != nil {
		t.Skipf("control: the parent cannot ptrace a normal child here (%v): the test cannot tell", err)
	}
	if procOwner(t, ctl.pid()) != uint32(os.Getuid()) {
		t.Fatalf("control: /proc/PID/environ is not owned by the child's uid")
	}
	ctlLimit := coreLimit(t, ctl.pid())

	h := startHelper(t, "on", dir)
	pid := h.pid()
	if got := procOwner(t, pid); got != 0 {
		t.Errorf("/proc/%d/environ is owned by uid %d: the process is still dumpable", pid, got)
	}
	for _, name := range []string{"mem", "environ"} {
		f, err := os.Open(fmt.Sprintf("/proc/%d/%s", pid, name))
		if err == nil {
			_ = f.Close()
			t.Errorf("a same-uid parent opened /proc/%d/%s of the hardened process", pid, name)
		} else if !errors.Is(err, os.ErrPermission) {
			t.Errorf("/proc/%d/%s: want a permission error, got %v", pid, name, err)
		}
	}
	if err := tryPtrace(pid); !errors.Is(err, unix.EPERM) {
		t.Errorf("ptrace attach by the same uid: want EPERM, got %v", err)
	}
	// BOTH limits are 1. A soft limit of 0 (the shell default on Ubuntu: the
	// control child had "0 unlimited") would still dump on a piped core_pattern,
	// and children inherit the soft limit.
	if got := coreLimit(t, pid); got != "1 1 bytes" {
		t.Errorf("RLIMIT_CORE of the hardened process = %q, want \"1 1 bytes\" (control had %q)", got, ctlLimit)
	}
}

// Limits seen by a child that starts with a given RLIMIT_CORE: soft 0 + hard
// unlimited (shell default) and soft 0 + hard 0 (a unit with LimitCORE=0).
func TestLimitCoreDumps(t *testing.T) {
	for _, c := range []struct {
		name             string
		cur, max         string
		wantCur, wantMax string
		wantProblem      bool
	}{
		{"soft 0, hard unlimited", "0", "unlimited", "1", "1", false},
		{"soft unlimited, hard unlimited", "unlimited", "unlimited", "1", "1", false},
		{"soft 0, hard 4096", "0", "4096", "1", "1", false},
		{"already 1/1", "1", "1", "1", "1", false},
		{"hard 0 cannot be raised", "0", "0", "0", "0", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestLimitCoreHelper$", "-test.v")
			cmd.Env = append(os.Environ(), "RGT_TEST_CORE_HELPER=1", "CORE_CUR="+c.cur, "CORE_MAX="+c.max)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("helper: %v\n%s", err, out)
			}
			want := fmt.Sprintf("CORE-RESULT %s %s problem=%v", c.wantCur, c.wantMax, c.wantProblem)
			if !strings.Contains(string(out), want) {
				t.Fatalf("want %q in:\n%s", want, out)
			}
		})
	}
}

func parseLimit(s string) uint64 {
	if s == "unlimited" {
		return unix.RLIM_INFINITY
	}
	var n uint64
	_, _ = fmt.Sscan(s, &n)
	return n
}

func TestLimitCoreHelper(t *testing.T) {
	if os.Getenv("RGT_TEST_CORE_HELPER") == "" {
		t.Skip("helper process")
	}
	start := unix.Rlimit{Cur: parseLimit(os.Getenv("CORE_CUR")), Max: parseLimit(os.Getenv("CORE_MAX"))}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &start); err != nil {
		t.Fatal(err)
	}
	rep := applyMemoryHardening(false)
	var got unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &got); err != nil {
		t.Fatal(err)
	}
	show := func(v uint64) string {
		if v == unix.RLIM_INFINITY {
			return "unlimited"
		}
		return fmt.Sprint(v)
	}
	fmt.Printf("CORE-RESULT %s %s problem=%v\n", show(got.Cur), show(got.Max), len(rep.Problems) > 0)
	if len(rep.Problems) == 0 {
		// The logged value is the one in force.
		want := fmt.Sprintf("RLIMIT_CORE=%d/%d (soft/hard)", got.Cur, got.Max)
		if !strings.Contains(strings.Join(rep.Applied, ","), want) {
			t.Fatalf("report %v does not say %q", rep.Applied, want)
		}
	}
}

func TestApplyMemoryHardeningOptOutDoesNothing(t *testing.T) {
	r := applyMemoryHardening(true)
	if !r.OptedOut || len(r.Applied) != 0 || len(r.Problems) != 0 {
		t.Fatalf("opt-out report: %s", r)
	}
}

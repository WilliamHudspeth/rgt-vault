//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// RGT-514, end to end: the real binary's `serve` is not dumpable and cannot be
// read or ptraced by the same uid, AND still does what it needs under that
// condition: it reads its key file, opens the vault, writes a 0600 log file,
// answers HTTP and honours the freeze file. --no-memory-hardening is the
// control (and the documented debugging switch).
func TestServeHardeningEndToEnd(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the same-uid checks")
	}
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)

	run := func(extra ...string) (pid int, logPath, freeze, base string, stop func()) {
		t.Helper()
		home := t.TempDir()
		if err := os.Chmod(home, 0o700); err != nil {
			t.Fatal(err)
		}
		env := append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "DBUS_SESSION_BUS_ADDRESS=",
			"RGT_VAULT_DB=", "RGT_VAULT_POLICY=", "RGT_VAULT_PROVIDER=", "RGT_VAULT_NO_MEMORY_HARDENING=", "RGT_VAULT_TOKEN=")
		db := filepath.Join(home, "vault", "vault.db")
		key := filepath.Join(home, "keys", "master.key")
		if err := os.MkdirAll(filepath.Dir(key), 0o700); err != nil {
			t.Fatal(err)
		}
		common := []string{"--db", db, "--provider", "file", "--master-key-file", key}
		initCmd := exec.Command(bin, append(common, "init")...)
		initCmd.Env = env
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		freezeDir := filepath.Join(home, "freeze")
		if err := os.Mkdir(freezeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		freeze = filepath.Join(freezeDir, "frozen")
		logPath = filepath.Join(home, "serve.log")
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		args := append(common, "serve", "--host", "127.0.0.1", "--port", fmt.Sprint(port),
			"--log-file", logPath, "--freeze-file", freeze)
		cmd := exec.Command(bin, append(args, extra...)...)
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		stop = func() {
			_ = cmd.Process.Signal(unix.SIGTERM)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
			}
		}
		t.Cleanup(stop)
		base = fmt.Sprintf("http://127.0.0.1:%d", port)
		deadline := time.Now().Add(30 * time.Second)
		for {
			resp, err := http.Get(base + "/healthz")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == 200 {
					break
				}
			}
			select {
			case <-done:
				b, _ := os.ReadFile(logPath)
				t.Fatalf("serve exited early; log:\n%s", b)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("serve did not become healthy")
			}
			time.Sleep(50 * time.Millisecond)
		}
		return cmd.Process.Pid, logPath, freeze, base, stop
	}

	readable := func(pid int, name string) error {
		f, err := os.Open(fmt.Sprintf("/proc/%d/%s", pid, name))
		if err == nil {
			_ = f.Close()
		}
		return err
	}
	waitLog := func(path, want string) bool {
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if b, _ := os.ReadFile(path); strings.Contains(string(b), want) {
				return true
			}
		}
		return false
	}

	// Control: the opt-out. Skips the test where even this cannot be read.
	pid, logPath, _, _, stop := run("--no-memory-hardening")
	if err := readable(pid, "mem"); err != nil {
		t.Skipf("control: the parent cannot read /proc/PID/mem of an unhardened serve here (%v)", err)
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "memory hardening is OFF") {
		t.Errorf("the opt-out is not logged loudly:\n%s", b)
	}
	stop()

	pid, logPath, freeze, base, _ := run()
	for _, name := range []string{"mem", "environ"} {
		if err := readable(pid, name); !errors.Is(err, os.ErrPermission) {
			t.Errorf("/proc/%d/%s of the hardened serve: want a permission error, got %v", pid, name, err)
		}
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid)); err != nil {
		t.Errorf("limits: %v", err)
	} else {
		// "Max core file size  <soft>  <hard>  bytes": both are 1.
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Max core file size") {
				if f := strings.Fields(l); len(f) < 7 || f[4] != "1" || f[5] != "1" {
					t.Errorf("core limit not lowered: %q", l)
				}
			}
		}
	}
	if !waitLog(logPath, "memory hardening on: PR_SET_DUMPABLE=0") {
		b, _ := os.ReadFile(logPath)
		t.Errorf("the hardening is not logged:\n%s", b)
	}
	if fi, err := os.Stat(logPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("log file under dumpable=0: %v %v", fi, err)
	}

	// The freeze watcher still sees the file while the process is not dumpable.
	if err := os.WriteFile(freeze, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !waitLog(logPath, "VAULT FROZEN") {
		b, _ := os.ReadFile(logPath)
		t.Fatalf("the freeze file was not noticed by the hardened serve:\n%s", b)
	}
	if err := os.Remove(freeze); err != nil {
		t.Fatal(err)
	}
	if !waitLog(logPath, "vault unfrozen") {
		t.Error("the unfreeze was not noticed")
	}
	resp, err := http.Get(base + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("healthz after the freeze round trip: %v %v", resp, err)
	}
}

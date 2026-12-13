//go:build linux

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// RGT-554: bubbletea's init() asks a terminal stdout for its background colour and, if the
// terminal never answers, waits termenv.OSCTimeout (5 s) before EVERY command. The commands
// that do not draw a TUI must start instantly on a terminal that answers nothing.
func TestNonTUICommandsStartFastOnSilentTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "rgt-vault")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for name, args := range map[string][]string{
		"version":    {"version"},
		"token list": {"token", "list"},
	} {
		t.Run(name, func(t *testing.T) {
			master, slave := openPty(t) // nothing ever reads or answers on master
			_ = master
			dir := t.TempDir()
			cmd := exec.Command(bin, args...)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.Env = []string{
				"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color",
				"RGT_VAULT_TOKEN_STORE=" + filepath.Join(dir, "tokens.json"),
			}
			cmd.Dir = dir
			// A controlling terminal makes the process foreground on the pty, which is when
			// termenv sends the query.
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			start := time.Now()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatal("did not exit within 15 s")
			}
			elapsed := time.Since(start)
			if elapsed > 500*time.Millisecond {
				t.Fatalf("%s took %v on a terminal that never answers, want < 0.5 s (bubbletea init background-colour query)", strings.Join(args, " "), elapsed)
			}
		})
	}
}

// The terminal-colour query did not disappear, it moved: the tui command still asks the terminal
// for its background colour (OSC 11) before it draws, so light terminals keep working.
func TestTUIStillQueriesBackgroundColour(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "rgt-vault")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	master, slave := openPty(t)
	dir := t.TempDir()
	cmd := exec.Command(bin, "--host", "http://127.0.0.1:1", "tui")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.Env = []string{
		"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "TERM=xterm-256color",
		"RGT_VAULT_TOKEN=tok_unused", "RGT_VAULT_TOKEN_STORE=" + filepath.Join(dir, "tokens.json"),
	}
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	got := make(chan string, 1)
	go func() {
		var seen strings.Builder
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			seen.Write(buf[:n])
			if strings.Contains(seen.String(), "\x1b]11;?") {
				got <- seen.String()
				return
			}
			if err != nil && err != io.EOF || n == 0 && err != nil {
				got <- seen.String()
				return
			}
		}
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, "\x1b]11;?") {
			t.Fatalf("tui never asked for the background colour; terminal saw %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no OSC 11 query from the tui command within 3 s")
	}
}

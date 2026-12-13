package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// RGT-554 guard that needs no terminal and no timing: the Go runtime prints every package's
// initialisation, in order, with GODEBUG=inittrace=1. quietterm (which sets TERM=dumb so that
// bubbletea's init() does not query the terminal) must come before termenv, lipgloss and bubbletea.
//
// That init() really sets TERM=dumb is checked by quietterm's own unit test, and its effect (no query on
// a silent terminal) by the pty test; this test checks the ORDER, which is what can silently regress.
func TestQuietTermInitializesBeforeTheTUILibraries(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary (about 40 s cold)")
	}
	bin := buildBinary(t)
	cmd := exec.Command(bin, "version")
	cmd.Env = append(os.Environ(), "GODEBUG=inittrace=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("version: %v\n%s", err, out)
	}
	pos := map[string]int{}
	for i, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "init" {
			if _, seen := pos[f[1]]; !seen {
				pos[f[1]] = i
			}
		}
	}
	const quiet = "github.com/WilliamHudspeth/rgt-vault/go/internal/quietterm"
	q, ok := pos[quiet]
	if !ok {
		t.Fatalf("quietterm is not in the init trace (is it still imported?):\n%s", out)
	}
	for _, pkg := range []string{"github.com/muesli/termenv", "github.com/charmbracelet/lipgloss", "github.com/charmbracelet/bubbletea"} {
		i, ok := pos[pkg]
		if !ok {
			t.Fatalf("%s is not in the init trace (renamed, or no longer linked: update this test):\n%s", pkg, out)
		}
		if q > i {
			t.Errorf("quietterm initialises at trace line %d, after %s (line %d): bubbletea's init() would query the terminal first", q, pkg, i)
		}
	}
}

// goTool is the go command of the toolchain running the tests ("" when there is none).
func goTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	name := "go"
	if runtime.GOOS == "windows" {
		name = "go.exe"
	}
	p := filepath.Join(runtime.GOROOT(), "bin", name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

// buildBinary builds this package's command into a temp directory; the test is skipped when there is
// no go command to build with.
func buildBinary(t *testing.T) string {
	t.Helper()
	goBin := goTool()
	if goBin == "" {
		t.Skip("no go command found to build the binary")
	}
	bin := filepath.Join(t.TempDir(), "rgt-vault")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command(goBin, "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

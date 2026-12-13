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
func TestQuietTermInitializesBeforeTheTUILibraries(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "rgt-vault")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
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

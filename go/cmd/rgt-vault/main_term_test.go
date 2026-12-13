package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// RGT-554: quietterm sets TERM=dumb during package initialisation so bubbletea's init() cannot query
// the terminal; the process must see the user's TERM again by the time main runs.
func TestTermRestoredAfterInit(t *testing.T) {
	if os.Getenv("RGT_TEST_PRINT_TERM") == "1" {
		os.Stdout.WriteString("TERM=" + os.Getenv("TERM") + "\n")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTermRestoredAfterInit$")
	cmd.Env = append(os.Environ(), "RGT_TEST_PRINT_TERM=1", "TERM=xterm-rgt-test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "TERM=xterm-rgt-test\n") {
		t.Fatalf("TERM not restored after init: %s", out)
	}
	cmd = exec.Command(os.Args[0], "-test.run=^TestTermRestoredAfterInit$")
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "TERM=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "RGT_TEST_PRINT_TERM=1")
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "TERM=\n") {
		t.Fatalf("an unset TERM must stay unset: %s", out)
	}
}

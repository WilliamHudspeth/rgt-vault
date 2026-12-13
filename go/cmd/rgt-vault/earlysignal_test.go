package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/servecmd"
)

// RGT-540 round-3 LOW-2: `rgt-vault serve` starts the freeze-signal capture
// before parsing flags (here the flags are bad, so serve never takes it
// over and it is still waiting); other commands do not.
func TestMainStartsFreezeSignalCaptureForServe(t *testing.T) {
	isolateEnv(t)
	t.Cleanup(servecmd.StopEarlyCapture)
	var out, errb bytes.Buffer
	if code := mainArgs([]string{"serve", "--no-such-flag"}, strings.NewReader(""), &out, &errb); code == 0 {
		t.Fatal("serve with a bad flag succeeded")
	}
	if !servecmd.EarlyCaptureActive() {
		t.Fatal("serve did not start the freeze-signal capture before flag parsing")
	}
	servecmd.StopEarlyCapture()
	if code := mainArgs([]string{"version"}, strings.NewReader(""), &out, &errb); code != 0 {
		t.Fatalf("version: %d %s", code, errb.String())
	}
	if servecmd.EarlyCaptureActive() {
		t.Fatal("a non-serve command captured the freeze signals")
	}
}

// RGT-512 review L-d: ArgsRunServe is a guess (any argument spelled "serve"), so
// `mcp --agent serve` starts the capture; once the command is known to be mcp
// the capture is given back, or SIGHUP would be swallowed for the whole run.
func TestNonServeCommandWithServeArgumentGivesBackTheCapture(t *testing.T) {
	isolateEnv(t)
	t.Cleanup(servecmd.StopEarlyCapture)
	var out, errb bytes.Buffer
	args := []string{"--token", "x", "mcp", "--agent", "serve"}
	if !servecmd.ArgsRunServe(args) {
		t.Fatal("test setup: the guess no longer matches")
	}
	mainArgs(args, strings.NewReader(""), &out, &errb)
	if servecmd.EarlyCaptureActive() {
		t.Fatal("mcp --agent serve kept the signal capture: SIGHUP would be swallowed")
	}
}

package main

import (
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/servecmd"
)

// RGT-540 round-3 LOW-2: the deprecated rgt-vault-server always starts the
// freeze-signal capture before parsing flags.
func TestRunStartsFreezeSignalCapture(t *testing.T) {
	t.Cleanup(servecmd.StopEarlyCapture)
	if code := run([]string{"--no-such-flag"}, servecmd.Env{}); code == 0 {
		t.Fatal("a bad flag succeeded")
	}
	if !servecmd.EarlyCaptureActive() {
		t.Fatal("rgt-vault-server did not start the freeze-signal capture")
	}
}

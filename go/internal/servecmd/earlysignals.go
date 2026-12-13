package servecmd

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks"
)

var early struct {
	mu  sync.Mutex
	s   *hooks.FreezeSignals
	hup chan os.Signal
}

// notifyHUP starts catching SIGHUP. From then on the signal no longer
// terminates the process (the default action, exit 129, which systemd's
// Restart=on-failure treats as a clean stop); it waits in the returned channel
// until the daemon's handler (watchSIGHUP) is attached and replays it.
func notifyHUP() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch
}

// CaptureFreezeSignalsEarly starts capturing SIGUSR1/SIGUSR2 for the
// `serve` that will run in this process (RGT-540 review LOW-4). A main that
// is about to run serve calls it before parsing flags, so a freeze signal
// sent at any point after process start-up is kept and applied once the
// kill switch exists. Without a later serve the captured signals are
// simply dropped. Calling it twice is a no-op.
func CaptureFreezeSignalsEarly() {
	early.mu.Lock()
	defer early.mu.Unlock()
	if early.s == nil {
		early.s = hooks.NotifyFreezeSignals()
	}
	if early.hup == nil {
		early.hup = notifyHUP() // logrotate sends a SIGHUP every day: never during start-up
	}
}

// EarlyCaptureActive reports whether an early capture is waiting for Run
// (tests of the mains).
func EarlyCaptureActive() bool {
	early.mu.Lock()
	defer early.mu.Unlock()
	return early.s != nil
}

// StopEarlyCapture stops and drops an early capture no Run took (tests).
func StopEarlyCapture() {
	early.mu.Lock()
	s, hup := early.s, early.hup
	early.s, early.hup = nil, nil
	early.mu.Unlock()
	if s != nil {
		s.Stop()
	}
	if hup != nil {
		signal.Stop(hup)
	}
}

// takeFreezeSignals hands the early capture to Run, or starts one now.
func takeFreezeSignals() *hooks.FreezeSignals {
	early.mu.Lock()
	defer early.mu.Unlock()
	s := early.s
	early.s = nil
	if s == nil {
		s = hooks.NotifyFreezeSignals()
	}
	return s
}

// ArgsRunServe reports whether a command line (without the program name)
// names the serve command, for CaptureFreezeSignalsEarly. A false positive
// (a flag value spelled "serve") only means freeze signals are captured and
// dropped by a command that does not use them.
func ArgsRunServe(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "serve" {
			return true
		}
	}
	return false
}

// takeHUP hands the early SIGHUP capture to Run, or starts one now. A SIGHUP
// that arrived before the handler is attached stays in the channel.
func takeHUP() chan os.Signal {
	early.mu.Lock()
	defer early.mu.Unlock()
	h := early.hup
	early.hup = nil
	if h == nil {
		h = notifyHUP()
	}
	return h
}

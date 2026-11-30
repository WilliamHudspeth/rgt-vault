package hooks

import (
	"os"
	"sync"
)

// maxPendingFreezeSignals bounds the signals kept before Attach (the
// oldest are dropped first; only the order of the last ones matters).
const maxPendingFreezeSignals = 64

// FreezeSignals captures the freeze signals (SIGUSR1 freeze, SIGUSR2
// unfreeze; Unix only) from the moment NotifyFreezeSignals returns. Until
// Attach, they are buffered in order; Attach replays them to the Freezer
// and then delivers new ones as they arrive. This closes the start-up
// window in which Go would otherwise swallow a SIGUSR1 sent while the vault
// is still opening (review M-2 of RGT-540). Without POSIX signals it is a
// no-op.
type FreezeSignals struct {
	ch       chan os.Signal
	attach   chan attachReq
	done     chan struct{}
	finished chan struct{}
	stopOnce sync.Once
	stopSig  func()
}

type attachReq struct {
	f    Freezer
	done chan struct{}
}

// NotifyFreezeSignals starts capturing the freeze signals. Call Stop when
// done (it is safe to call more than once).
func NotifyFreezeSignals() *FreezeSignals {
	s := &FreezeSignals{
		ch:       make(chan os.Signal, maxPendingFreezeSignals), // as large as the pending buffer
		attach:   make(chan attachReq),
		done:     make(chan struct{}),
		finished: make(chan struct{}),
	}
	s.stopSig = notifyFreezeSignals(s.ch)
	go s.run()
	return s
}

func (s *FreezeSignals) run() {
	defer close(s.finished)
	var target Freezer
	var pending []os.Signal
	for {
		select {
		case <-s.done:
			return
		case a := <-s.attach:
			target = a.f
			for _, sig := range pending {
				deliverFreezeSignal(target, sig)
			}
			pending = nil
			close(a.done)
		case sig := <-s.ch:
			if target == nil {
				if len(pending) == maxPendingFreezeSignals {
					pending = pending[1:]
				}
				pending = append(pending, sig)
				continue
			}
			deliverFreezeSignal(target, sig)
		}
	}
}

// Attach replays the buffered signals to f, in order, then delivers new
// ones. It returns once the replay is done. Attach after Stop is a no-op.
func (s *FreezeSignals) Attach(f Freezer) {
	req := attachReq{f: f, done: make(chan struct{})}
	select {
	case s.attach <- req:
		<-req.done
	case <-s.finished:
	}
}

// Stop stops capturing and waits for the goroutine.
func (s *FreezeSignals) Stop() {
	s.stopOnce.Do(func() {
		s.stopSig()
		close(s.done)
		<-s.finished
	})
}

// InstallFreezeSignalHandler makes SIGUSR1 freeze and SIGUSR2 unfreeze h
// (python install_freeze_signal_handler; reasons "USR1 signal" / "USR2
// signal"). The returned stop function uninstalls the handler and waits for
// the goroutine; it is safe to call more than once. On platforms without
// POSIX signals it is a no-op.
func InstallFreezeSignalHandler(h Freezer) (stop func()) {
	s := NotifyFreezeSignals()
	s.Attach(h)
	return s.Stop
}

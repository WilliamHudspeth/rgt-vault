//go:build unix

package hooks

import (
	"syscall"
	"testing"
	"time"
)

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFreezeSignals(t *testing.T) {
	h := NewOffHook()
	reasons := make(chan string, 4)
	h.OnFreezeChange(func(_ bool, r string) { reasons <- r })
	stop := InstallFreezeSignalHandler(h)
	defer stop()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, h.Frozen)
	if r := <-reasons; r != "USR1 signal" {
		t.Fatalf("reason %q", r)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return !h.Frozen() })
	if r := <-reasons; r != "USR2 signal" {
		t.Fatalf("reason %q", r)
	}
	stop()
	stop() // idempotent
}

// A signal sent before Attach (while serve is still opening the vault) is
// buffered and replayed, in order (review M-2 of RGT-540).
func TestFreezeSignalsBufferedUntilAttach(t *testing.T) {
	s := NotifyFreezeSignals()
	defer s.Stop()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // delivered to the buffer, nobody attached
	h := NewOffHook()
	if h.Frozen() {
		t.Fatal("frozen before attach")
	}
	s.Attach(h)
	if !h.Frozen() {
		t.Fatal("the SIGUSR1 sent before Attach was lost")
	}
	// USR1 then USR2 before attach: replayed in order, net unfrozen.
	s2 := NotifyFreezeSignals()
	defer s2.Stop()
	s.Stop()
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGUSR1)
	time.Sleep(20 * time.Millisecond)
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGUSR2)
	time.Sleep(50 * time.Millisecond)
	h2 := NewOffHook()
	var reasons []string
	h2.OnFreezeChange(func(_ bool, r string) { reasons = append(reasons, r) })
	s2.Attach(h2)
	if h2.Frozen() || len(reasons) != 2 || reasons[0] != "USR1 signal" || reasons[1] != "USR2 signal" {
		t.Fatalf("replay: frozen=%v reasons=%v", h2.Frozen(), reasons)
	}
	s2.Stop()
	s2.Attach(h2) // after Stop: no-op, no hang
}

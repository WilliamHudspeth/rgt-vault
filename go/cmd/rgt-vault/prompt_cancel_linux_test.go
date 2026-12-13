//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openPty returns a pseudo-terminal pair (master, slave).
func openPty(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skipf("ptsname: %v", err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("open slave: %v", err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// Ctrl-C at the TOTP prompt on a real terminal: the prompt returns, exit code 130,
// and the terminal is NOT left with echo off (the shell would be unusable).
func TestAskTOTPCancelledRestoresTerminal(t *testing.T) {
	m, slave := openPty(t)
	if !echoOn(t, slave) {
		t.Fatal("precondition: echo is on")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &cli{stdin: slave, ctx: ctx}
	var errb safeBuffer
	type res struct {
		code string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		code, err := c.askTOTP(pendingRequest{ID: "r1", Namespace: "ns", SecretName: "s", Agent: "a"}, &errb)
		ch <- res{code, err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(errb.String(), "TOTP code") {
		if time.Now().After(deadline) {
			t.Fatalf("no prompt: %q", errb.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if echoOn(t, slave) {
		t.Fatal("echo should be off while the code is asked for")
	}
	cancel()
	select {
	case r := <-ch:
		if !errors.Is(r.err, errPromptCancelled) || r.code != "" || exitCode(r.err) != 130 {
			t.Fatalf("got %q, %v", r.code, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl-C at the TOTP prompt did nothing")
	}
	if !echoOn(t, slave) {
		t.Fatal("the terminal was left with echo off")
	}
	_ = m
}

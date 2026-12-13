package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Ctrl-C at the [y/N] prompt: main's signal.NotifyContext swallows SIGINT into the
// context, so a prompt that does not watch the context ignores it.

// A read that never returns is abandoned as soon as the context is cancelled.
func TestReadLineVisibleCancelled(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	var out bytes.Buffer
	go func() {
		l, err := readLineVisible(ctx, pr, &out, "Approve? ")
		ch <- res{l, err}
	}()
	select {
	case <-ch:
		t.Fatal("returned before any input or cancellation")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case r := <-ch:
		if !errors.Is(r.err, errPromptCancelled) || r.line != "" || exitCode(r.err) != 130 {
			t.Fatalf("got %q, %v (exit %d)", r.line, r.err, exitCode(r.err))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the prompt ignored the cancelled context")
	}
}

// An answer that arrives together with the cancellation is not an answer: Ctrl-C never approves.
// The context here reports its cancellation (Err) but its Done channel never fires, so the
// select can only take the finished read: the re-check after it is what is tested.
func TestReadLineCancellationBeatsAnAnswer(t *testing.T) {
	ctx := &lateCancelCtx{Context: context.Background()}
	answer := strings.NewReader("y\n")
	in := readerFunc(func(p []byte) (int, error) {
		ctx.cancelled.Store(true) // Ctrl-C lands while the read completes with "y"
		return answer.Read(p)
	})
	var out bytes.Buffer
	line, err := readLineVisible(ctx, in, &out, "? ")
	if !errors.Is(err, errPromptCancelled) || line != "" {
		t.Fatalf("got %q, %v: a cancelled prompt returned an answer", line, err)
	}
}

type lateCancelCtx struct {
	context.Context
	cancelled atomic.Bool
}

func (c *lateCancelCtx) Done() <-chan struct{} { return nil }
func (c *lateCancelCtx) Err() error {
	if c.cancelled.Load() {
		return context.Canceled
	}
	return nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// An answer that is already there still wins over a live context.
func TestReadLineVisibleUncancelled(t *testing.T) {
	var out bytes.Buffer
	got, err := readLineVisible(context.Background(), strings.NewReader("y\n"), &out, "? ")
	if err != nil || got != "y" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// `requests approve --latest` at the prompt: cancel => exit 130, request NOT approved.
func TestRequestsLatestCancelledAtPrompt(t *testing.T) {
	s := startRealStack(t, stackOpts{approval: true})
	if code, _, e := s.agent(t, "v\n", "set", "k", "--namespace", "prod", "--purpose", "setup"); code != 0 {
		t.Fatalf("set: %d %s", code, e)
	}
	wait := startUse(t, s, "prod", "k")
	id := pendingID(t, s)[0]

	old := term
	term = terminalIO{isTerminal: func(io.Reader) bool { return true }, readLine: readLineVisible, readSecret: old.readSecret}
	t.Cleanup(func() { term = old })

	pr, pw := io.Pipe() // a terminal that never answers
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb safeBuffer
	done := make(chan int, 1)
	go func() {
		done <- runContext(ctx, []string{"--host", s.url, "--token", s.opTok, "requests", "approve", "--latest"}, pr, &out, &errb)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(errb.String(), "[y/N]") {
		if time.Now().After(deadline) {
			t.Fatalf("no prompt: %q", errb.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel() // what main's NotifyContext does on Ctrl-C
	select {
	case code := <-done:
		if code != 130 || !strings.Contains(errb.String(), "cancelled") || strings.Contains(out.String(), "approved") {
			t.Fatalf("exit %d out %q err %q", code, out.String(), errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl-C at the [y/N] prompt did nothing")
	}
	// Cancellation is not approval: the request is still pending.
	if _, lst, _ := s.operator(t, "", "requests", "list"); !strings.Contains(lst, id) {
		t.Fatalf("the request was changed by a cancelled prompt: %q", lst)
	}
	if c, _, e := s.operator(t, "", "requests", "deny", id, "--reason", "cleanup"); c != 0 {
		t.Fatalf("deny: %d %s", c, e)
	}
	wait()
}

// safeBuffer is a bytes.Buffer that a test can read while the command writes to it.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

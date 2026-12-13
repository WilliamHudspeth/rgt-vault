package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
)

// RGT-510: serve builds the capability replay cache with a per-agent quota and
// tells the notifier when an agent hits it. An agent that mints tokens for
// itself in a loop is refused while another agent keeps working. Mutation
// check: dropping the observer in capabilityVerifier fails the event check;
// dropping the quota in the cache fails the "other agent" check upstream
// (captoken tests).
func TestCapabilityReplayCacheQuotaAndAlert(t *testing.T) {
	dir := t.TempDir()
	hk := writeFile(t, filepath.Join(dir, "harness.key"), strings.Repeat("ab", 32)+"\n")
	var mu sync.Mutex
	var got []approval.Event
	n := approval.NotifierFunc(func(_ context.Context, e approval.Event) { mu.Lock(); got = append(got, e); mu.Unlock() })
	v, _, err := capabilityVerifier(StackOptions{HarnessKeyFile: hk, Notifier: n})
	if err != nil {
		t.Fatal(err)
	}
	g, ok := v.(*captoken.ReplayGuard)
	if !ok {
		t.Fatalf("verifier is %T, want the replay guard", v)
	}
	var last error
	var lastTok string
	accepted := 0
	for i := 0; i < captoken.DefaultReplayAgentQuota+20; i++ {
		tok, err := g.Sign("flooder", "cap.x", 1, map[string]any{"i": i}, 600)
		if err != nil {
			t.Fatal(err)
		}
		lastTok = tok
		if _, err := g.Verify(tok); err != nil {
			last = err
		} else {
			accepted++
		}
	}
	if accepted != captoken.DefaultReplayAgentQuota || !errors.Is(last, captoken.ErrReplayQuota) || errors.Is(last, captoken.ErrReplay) {
		t.Fatalf("flooder accepted %d (want %d), last = %v", accepted, captoken.DefaultReplayAgentQuota, last)
	}
	tok, _ := g.Sign("alice", "cap.x", 1, nil, 600)
	if _, err := g.Verify(tok); err != nil {
		t.Fatalf("alice refused while another agent flooded: %v", err)
	}
	// Delivery is asynchronous: wait for the event.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	var quota []approval.Event
	for _, e := range got {
		if e.Kind == approval.EventReplayPressure && e.Agent == "flooder" && strings.Contains(e.Detail, "agent_quota") {
			quota = append(quota, e)
		}
	}
	if len(quota) != 1 {
		t.Fatalf("quota events = %d of %d: %+v", len(quota), len(got), got)
	}
	if !strings.Contains(quota[0].Detail, fmt.Sprintf("agent_quota=%d", captoken.DefaultReplayAgentQuota)) {
		t.Fatalf("detail = %q", quota[0].Detail)
	}
	for _, e := range got {
		if strings.Contains(e.Detail+e.Agent, lastTok) || strings.Contains(e.Detail, "eyJ") {
			t.Fatalf("an event carries a token: %+v", e)
		}
	}
	// A nil notifier is allowed (the log line is the alarm).
	replayAlerter(nil)(captoken.ReplayEvent{Kind: captoken.ReplayCacheHigh, Agent: "x", Live: 1, Max: 2})
}

// RGT-510 review (LOW-1): a notifier that never returns does not stall token
// verification, and the goroutines it holds are bounded. Mutation check: a
// synchronous observer hangs the first Verify that raises an alarm.
func TestReplayAlerterNeverBlocksTheCaller(t *testing.T) {
	release := make(chan struct{})
	var started sync.WaitGroup
	started.Add(1)
	var once sync.Once
	n := approval.NotifierFunc(func(context.Context, approval.Event) {
		once.Do(started.Done)
		<-release
	})
	defer close(release)
	obs := replayAlerter(n)
	returned := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ { // far more events than may be in flight
			obs(captoken.ReplayEvent{Kind: captoken.ReplayCacheFull, Agent: "a", Live: 1, Max: 1})
		}
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the observer blocked on a slow notifier")
	}
	started.Wait() // the first event did reach the notifier
}

// MED-1: the quota is an operator setting, wired through StackOptions. Mutation
// check: not passing ReplayAgentQuota on fails the second block.
func TestCapabilityReplayAgentQuotaIsConfigurable(t *testing.T) {
	dir := t.TempDir()
	hk := writeFile(t, filepath.Join(dir, "harness.key"), strings.Repeat("ab", 32)+"\n")
	v, _, err := capabilityVerifier(StackOptions{HarnessKeyFile: hk, ReplayAgentQuota: 7})
	if err != nil {
		t.Fatal(err)
	}
	g := v.(*captoken.ReplayGuard)
	ok := 0
	var last error
	for i := 0; i < 20; i++ {
		tok, _ := g.Sign("busy", "cap.x", 1, map[string]any{"i": i}, 600)
		if _, err := g.Verify(tok); err == nil {
			ok++
		} else {
			last = err
		}
	}
	if ok != 7 || !errors.Is(last, captoken.ErrReplayQuota) {
		t.Fatalf("accepted %d with a quota of 7, last = %v", ok, last)
	}
	// The default admits a busy honest agent: 900 calls inside one 60 s lifetime.
	v, _, err = capabilityVerifier(StackOptions{HarnessKeyFile: hk})
	if err != nil {
		t.Fatal(err)
	}
	g = v.(*captoken.ReplayGuard)
	for i := 0; i < 900; i++ {
		tok, _ := g.Sign("busy", "cap.x", 1, map[string]any{"i": i}, 60)
		if _, err := g.Verify(tok); err != nil {
			t.Fatalf("call %d of an honest busy agent: %v", i, err)
		}
	}
}

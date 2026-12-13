package hooks

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// RGT-510: the 2FA hook's replay cache has a per-agent quota, and a full cache
// evicts the heaviest agent's ids, so one agent cannot push another agent's
// ids out (which would let them be replayed). Mutation check: without the
// quota test in accept, the flooder fills the cache and the eviction removes
// alice's ids.
func TestTwoFactorReplayQuotaFlooderCannotEvictOthers(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	far := now.Unix() + 3600
	h, err := NewTwoFactorHook(testKey, WithClock(func() time.Time { return now }),
		WithReplayCacheSize(20), WithReplayAgentQuota(6))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if r := h.accept("alice", fmt.Sprintf("alice-%d", i), far+int64(i), "ok"); r.Decision != vault.HookAllow {
			t.Fatal(r)
		}
	}
	denied := 0
	for i := 0; i < 100; i++ {
		r := h.accept("flooder", fmt.Sprintf("fl-%d", i), far+int64(i), "ok")
		if r.Decision != vault.HookAllow {
			denied++
			if !strings.Contains(r.Reason, "quota") {
				t.Fatalf("flooder denial = %q", r.Reason)
			}
		}
	}
	if denied != 94 {
		t.Fatalf("flooder denied %d times, want 94 (quota 6)", denied)
	}
	// Alice's ids are still there: a replay is still caught.
	for i := 0; i < 3; i++ {
		if r := h.accept("alice", fmt.Sprintf("alice-%d", i), far, "ok"); r.Reason != "capability_token replay detected" {
			t.Fatalf("alice-%d was pushed out of the cache: %+v", i, r)
		}
	}
	// ... and other agents keep working.
	if r := h.accept("bob", "bob-0", far, "ok"); r.Decision != vault.HookAllow {
		t.Fatalf("bob: %+v", r)
	}
	// When the cache is full anyway (many agents), the heaviest agent pays.
	for _, a := range []string{"c1", "c2", "c3"} {
		for i := 0; i < 3; i++ {
			h.accept(a, fmt.Sprintf("%s-%d", a, i), far, "ok")
		}
	}
	if len(h.seen) > 20 {
		t.Fatalf("cache over its bound: %d", len(h.seen))
	}
	if _, ok := h.seen["alice-0"]; !ok {
		t.Fatalf("a light agent's id was evicted while a heavier agent held more: %v", h.perAgent)
	}
	counted := 0
	for _, n := range h.perAgent {
		counted += n
	}
	if counted != len(h.seen) || len(h.owner) != len(h.seen) {
		t.Fatalf("bookkeeping drift: seen=%d owner=%d perAgent sum=%d", len(h.seen), len(h.owner), counted)
	}
}

func TestTwoFactorReplayQuotaFreesOnExpiryAndClamps(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	clock := now
	h, _ := NewTwoFactorHook(testKey, WithClock(func() time.Time { return clock }), WithReplayAgentQuota(0))
	if h.quota != 1 {
		t.Fatalf("quota clamp = %d", h.quota)
	}
	if r := h.accept("a", "a0", now.Unix()+10, "ok"); r.Decision != vault.HookAllow {
		t.Fatal(r)
	}
	if r := h.accept("a", "a1", now.Unix()+10, "ok"); r.Decision != vault.HookDeny {
		t.Fatalf("over quota: %+v", r)
	}
	clock = now.Add(11 * time.Second)
	if r := h.accept("a", "a2", now.Unix()+100, "ok"); r.Decision != vault.HookAllow {
		t.Fatalf("after expiry: %+v", r)
	}
	if len(h.seen) != 1 || h.perAgent["a"] != 1 {
		t.Fatalf("seen=%v perAgent=%v", h.seen, h.perAgent)
	}
}

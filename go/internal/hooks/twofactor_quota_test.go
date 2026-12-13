package hooks

import (
	"fmt"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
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
		WithReplayCacheSize(16), WithReplayAgentQuota(6))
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
	// 3 (alice) + 6 (flooder) + 1 (bob) = 10 entries; the next 9 reach 19 > 16,
	// so the cache must evict, and it must evict the flooder's.
	flooderBefore := h.perAgent["flooder"]
	for _, a := range []string{"c1", "c2", "c3"} {
		for i := 0; i < 3; i++ {
			if r := h.accept(a, fmt.Sprintf("%s-%d", a, i), far, "ok"); r.Decision != vault.HookAllow {
				t.Fatalf("%s-%d: %+v", a, i, r)
			}
		}
	}
	if len(h.seen) > 16 {
		t.Fatalf("cache over its bound: %d", len(h.seen))
	}
	if h.perAgent["flooder"] >= flooderBefore {
		t.Fatalf("the cache filled up without evicting the heaviest agent's ids: flooder %d -> %d (%v)", flooderBefore, h.perAgent["flooder"], h.perAgent)
	}
	if h.perAgent["alice"] != 3 || h.perAgent["bob"] != 1 {
		t.Fatalf("a light agent lost ids: %v", h.perAgent)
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

// RGT-510 review (Kilo): a quota hit in the hook's cache is reported through
// the observer, rate-limited, without the token. Mutation check: not calling
// the observer fails this test.
func TestTwoFactorReplayQuotaHitIsObserved(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	var evs []captoken.ReplayEvent
	h, err := NewTwoFactorHook(testKey, WithClock(func() time.Time { return now }),
		WithReplayAgentQuota(2), WithReplayObserver(func(e captoken.ReplayEvent) { evs = append(evs, e) }))
	if err != nil {
		t.Fatal(err)
	}
	far := now.Unix() + 3600
	for i := 0; i < 50; i++ {
		h.accept("flooder", fmt.Sprintf("secret-token-id-%d", i), far, "ok")
	}
	if len(evs) != 1 {
		t.Fatalf("%d events for 48 refusals, want 1 (rate-limited): %+v", len(evs), evs)
	}
	e := evs[0]
	if e.Kind != captoken.ReplayAgentQuota || e.Agent != "flooder" || e.AgentQuota != 2 || e.AgentLive != 2 {
		t.Fatalf("event = %+v", e)
	}
	if strings.Contains(fmt.Sprint(e), "secret-token-id") {
		t.Fatal("the event carries a token id")
	}
	now = now.Add(61 * time.Second)
	h.accept("flooder", "again", far, "ok")
	if len(evs) != 2 {
		t.Fatalf("no event a minute later: %d", len(evs))
	}
}

// The observer is reachable from the production constructor, not only from
// NewTwoFactorHook (Kilo, round 2). Mutation check: not passing it on in
// fromConfig fails this test.
func TestFromConfigWiresTheReplayObserver(t *testing.T) {
	var got []captoken.ReplayEvent
	h, err := FromConfig(Config{Mode: "two_factor", TwoFactor: &TwoFactorConfig{SharedSecret: string(testKey)},
		ReplayObserver: func(e captoken.ReplayEvent) { got = append(got, e) }})
	if err != nil {
		t.Fatal(err)
	}
	th := h.(*TwoFactorHook)
	th.quota = 1
	far := time.Now().Unix() + 3600
	th.accept("a", "id-1", far, "ok")
	th.accept("a", "id-2", far, "ok")
	if len(got) != 1 || got[0].Kind != captoken.ReplayAgentQuota || got[0].Agent != "a" {
		t.Fatalf("events = %+v", got)
	}
}

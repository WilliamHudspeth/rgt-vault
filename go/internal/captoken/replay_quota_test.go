package captoken

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// RGT-510: a per-agent quota inside the replay cache. Mutation check: with the
// quota test removed from Consume, TestReplayQuotaFlooderCannotBlockOthers
// fails (the flooder fills the cache and the honest agent is refused).

func mint(t *testing.T, g *ReplayGuard, agent string, i, ttl int) string {
	t.Helper()
	tok, err := g.Sign(agent, "cap", 1, map[string]any{"i": i}, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestReplayQuotaFlooderCannotBlockOthers(t *testing.T) {
	g, _ := guardFixture(t, WithReplayCacheSize(40), WithReplayAgentQuota(10))
	// The flooder mints for itself without end; only its own quota fills.
	accepted := 0
	var quotaErr error
	for i := 0; i < 200; i++ {
		if _, err := g.Verify(mint(t, g, "flooder", i, 600)); err != nil {
			quotaErr = err
			continue
		}
		accepted++
	}
	if accepted != 10 {
		t.Fatalf("flooder got %d tokens in, want its quota of 10", accepted)
	}
	if !errors.Is(quotaErr, ErrReplay) || !strings.Contains(quotaErr.Error(), "quota") {
		t.Fatalf("flooder's refusal = %v", quotaErr)
	}
	if g.Len() != 10 {
		t.Fatalf("Len = %d: the cache grew past the flooder's quota", g.Len())
	}
	// Other agents are not affected, up to their own quotas.
	for _, agent := range []string{"alice", "bob", "carol"} {
		for i := 0; i < 10; i++ {
			if _, err := g.Verify(mint(t, g, agent, i, 600)); err != nil {
				t.Fatalf("%s token %d refused while another agent flooded: %v", agent, i, err)
			}
		}
	}
	// The flooder stays refused; the others' accepted tokens stay replay-protected
	// (nothing was evicted to make room).
	if _, err := g.Verify(mint(t, g, "flooder", 1000, 600)); !errors.Is(err, ErrReplay) {
		t.Fatalf("flooder after others = %v", err)
	}
	tk := mint(t, g, "alice", 0, 600)
	if _, err := g.Verify(tk); !errors.Is(err, ErrReplay) {
		t.Fatalf("alice's token 0 can be replayed: %v", err)
	}
}

func TestReplayQuotaFreesOnExpiryAndKeepsCountsExact(t *testing.T) {
	g, clk := guardFixture(t, WithReplayAgentQuota(3))
	for i := 0; i < 3; i++ {
		if _, err := g.Verify(mint(t, g, "a", i, 10)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.Verify(mint(t, g, "a", 3, 10)); !errors.Is(err, ErrReplay) {
		t.Fatalf("over quota = %v", err)
	}
	// A refused token is not remembered and does not count.
	if g.Len() != 3 || g.perAgnt["a"] != 3 {
		t.Fatalf("Len=%d perAgent=%v", g.Len(), g.perAgnt)
	}
	clk.add(11 * time.Second)
	for i := 10; i < 13; i++ {
		if _, err := g.Verify(mint(t, g, "a", i, 10)); err != nil {
			t.Fatalf("after expiry: %v", err)
		}
	}
	if g.Len() != 3 || g.perAgnt["a"] != 3 || len(g.perAgnt) != 1 {
		t.Fatalf("after expiry Len=%d perAgent=%v", g.Len(), g.perAgnt)
	}
	clk.add(11 * time.Second)
	if _, err := g.Verify(mint(t, g, "b", 0, 10)); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.perAgnt["a"]; ok {
		t.Fatalf("an agent with no live entries is still tracked: %v", g.perAgnt)
	}
}

func TestReplayQuotaDefaultsAndClamp(t *testing.T) {
	g, _ := guardFixture(t)
	if g.quota != DefaultReplayAgentQuota || DefaultReplayAgentQuota*16 > DefaultReplayCacheSize {
		t.Fatalf("quota %d vs cache %d", g.quota, DefaultReplayCacheSize)
	}
	g, _ = guardFixture(t, WithReplayAgentQuota(-3))
	if g.quota != 1 {
		t.Fatalf("clamp = %d", g.quota)
	}
}

func TestReplayObserverEventsAreRateLimitedAndTokenFree(t *testing.T) {
	var mu sync.Mutex
	var evs []ReplayEvent
	obs := func(e ReplayEvent) { mu.Lock(); evs = append(evs, e); mu.Unlock() }
	g, clk := guardFixture(t, WithReplayCacheSize(8), WithReplayAgentQuota(3), WithReplayObserver(obs))
	kinds := func() map[ReplayEventKind]int {
		mu.Lock()
		defer mu.Unlock()
		m := map[ReplayEventKind]int{}
		for _, e := range evs {
			m[e.Kind]++
		}
		return m
	}
	// 100 refusals of a flooder: one quota event, not 100.
	for i := 0; i < 100; i++ {
		_, _ = g.Verify(mint(t, g, "flooder", i, 600))
	}
	if k := kinds(); k[ReplayAgentQuota] != 1 {
		t.Fatalf("quota events = %v", k)
	}
	mu.Lock()
	e := evs[len(evs)-1]
	mu.Unlock()
	if e.Kind != ReplayAgentQuota || e.Agent != "flooder" || e.AgentLive != 3 || e.AgentQuota != 3 {
		t.Fatalf("event = %+v", e)
	}
	// 75 % of 8 is 6 entries: two more agents push the cache over it, once.
	for _, a := range []string{"b", "c"} {
		for i := 0; i < 3; i++ {
			_, _ = g.Verify(mint(t, g, a, i, 600))
		}
	}
	if k := kinds(); k[ReplayCacheHigh] != 1 {
		t.Fatalf("high-water events = %v", k)
	}
	// The cache (8) is now full at 9 > 8? agents a,b,c hold 3+3+3: the third
	// agent's last token was refused as full.
	if k := kinds(); k[ReplayCacheFull] != 1 {
		t.Fatalf("full events = %v", k)
	}
	// After a minute the alarm may speak again.
	clk.add(61 * time.Second)
	before := kinds()[ReplayAgentQuota]
	_, _ = g.Verify(mint(t, g, "flooder", 5000, 600))
	if kinds()[ReplayAgentQuota] != before+1 {
		t.Fatalf("no new quota event a minute later: %v", kinds())
	}
	for _, e := range evs {
		if strings.Contains(fmt.Sprint(e), "eyJ") {
			t.Fatalf("an event carries token material: %+v", e)
		}
	}
}

func TestReplayQuotaConcurrent(t *testing.T) {
	g, _ := guardFixture(t, WithReplayCacheSize(1000), WithReplayAgentQuota(50))
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := map[string]int{}
	for w := 0; w < 8; w++ {
		for _, agent := range []string{"x", "y"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 40; i++ {
					if _, err := g.Verify(mint(t, g, agent, w*1000+i, 600)); err == nil {
						mu.Lock()
						ok[agent]++
						mu.Unlock()
					}
				}
			}()
		}
	}
	wg.Wait()
	if ok["x"] != 50 || ok["y"] != 50 {
		t.Fatalf("accepted per agent = %v, want exactly the quota (50) each", ok)
	}
}

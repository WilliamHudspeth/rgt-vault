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
	if !errors.Is(quotaErr, ErrReplayQuota) || errors.Is(quotaErr, ErrReplay) || !errors.Is(quotaErr, ErrToken) ||
		strings.Contains(quotaErr.Error(), "token replay") || !strings.Contains(quotaErr.Error(), "quota") {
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
	if _, err := g.Verify(mint(t, g, "flooder", 1000, 600)); !errors.Is(err, ErrReplayQuota) {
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
	if _, err := g.Verify(mint(t, g, "a", 3, 10)); !errors.Is(err, ErrReplayQuota) {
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
	// 17 calls a second for a 60 s token lifetime (MED-1 of the PR #107 review).
	if DefaultReplayAgentQuota < 16*60 {
		t.Fatalf("the default quota %d refuses an agent making 16 calls a second with 60 s tokens", DefaultReplayAgentQuota)
	}
	if g.quota != DefaultReplayAgentQuota || DefaultReplayAgentQuota > DefaultReplayCacheSize {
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

// MED-1 of the PR #107 review: a busy but honest agent is not refused by the
// default quota. 300 tokens in one lifetime used to be refused from the 257th.
// Mutation check: a default of 256 fails this test.
func TestReplayDefaultQuotaAdmitsABusyAgent(t *testing.T) {
	g, _ := guardFixture(t)
	for i := 0; i < 900; i++ {
		if _, err := g.Verify(mint(t, g, "busy", i, 60)); err != nil {
			t.Fatalf("call %d of an honest busy agent refused: %v", i, err)
		}
	}
}

// The quota and the cache-full refusal are not replays: the token is not
// consumed and can be presented again once entries expire, which a harness
// reading "replay" as "my response was lost, do not retry" would never do.
func TestReplayQuotaRefusalDoesNotConsumeTheToken(t *testing.T) {
	g, clk := guardFixture(t, WithReplayAgentQuota(2))
	for i := 0; i < 2; i++ {
		if _, err := g.Verify(mint(t, g, "a", i, 10)); err != nil {
			t.Fatal(err)
		}
	}
	tok := mint(t, g, "a", 99, 600)
	if _, err := g.Verify(tok); !errors.Is(err, ErrReplayQuota) {
		t.Fatalf("over quota = %v", err)
	}
	clk.add(11 * time.Second) // the two short tokens expire
	if _, err := g.Verify(tok); err != nil {
		t.Fatalf("the same token after entries expired: %v", err)
	}
	if _, err := g.Verify(tok); !errors.Is(err, ErrReplay) || errors.Is(err, ErrReplayQuota) {
		t.Fatalf("a real reuse = %v", err)
	}
}

// ReplayAlerts: one event per kind and agent per minute, a few per kind per
// minute whatever the agents, keyed by kind alone for the cache alarms, a
// bounded table that drops stale keys.
func TestReplayAlertsLimits(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	a := NewReplayAlerts(clk.now)
	if !a.Allow(ReplayAgentQuota, "x") || a.Allow(ReplayAgentQuota, "x") {
		t.Fatal("one event per agent per minute")
	}
	// A client that invents agent ids (legacy shared-token mode) gets at most
	// maxAlertsPerKindPerWindow events a minute, not one per id.
	got := 1
	for i := 0; i < 5000; i++ {
		if a.Allow(ReplayAgentQuota, fmt.Sprintf("fake-%d", i)) {
			got++
		}
	}
	if got != maxAlertsPerKindPerWindow {
		t.Fatalf("%d quota events in a minute, want %d", got, maxAlertsPerKindPerWindow)
	}
	// Cache alarms ignore the agent: one per minute.
	if !a.Allow(ReplayCacheFull, "a") || a.Allow(ReplayCacheFull, "b") || a.Allow(ReplayCacheFull, "c") {
		t.Fatal("cache_full must be keyed by kind alone")
	}
	if !a.Allow(ReplayCacheHigh, "a") || a.Allow(ReplayCacheHigh, "b") {
		t.Fatal("cache_high must be keyed by kind alone")
	}
	// A minute later the budget is back and stale keys are dropped.
	clk.add(61 * time.Second)
	if !a.Allow(ReplayAgentQuota, "x") {
		t.Fatal("no event a minute later")
	}
	if a.Len() > 4 {
		t.Fatalf("stale keys kept: %d", a.Len())
	}
}

// The rate-limit table stays small however many agent ids are invented and for
// however long: keys older than a minute are dropped, and a minute admits only
// a few events per kind. Mutation check: dropping the sweep in Allow makes Len
// grow with the hours.
func TestReplayAlertsTableIsBounded(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	a := NewReplayAlerts(clk.now)
	most := 0
	for i := 0; i < 20000; i++ {
		a.Allow(ReplayAgentQuota, fmt.Sprintf("a%d", i))
		a.Allow(ReplayCacheFull, fmt.Sprintf("a%d", i))
		clk.add(500 * time.Millisecond)
		if n := a.Len(); n > most {
			most = n
		}
	}
	if limit := 2*maxAlertsPerKindPerWindow + 4; most > limit {
		t.Fatalf("the table reached %d keys, want at most %d", most, limit)
	}
}

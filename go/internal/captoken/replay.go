package captoken

import (
	"sync"
	"time"
)

// DefaultReplayCacheSize bounds how many live token ids a ReplayGuard keeps.
const DefaultReplayCacheSize = 4096

// DefaultReplayAgentQuota bounds how many live token ids ONE agent may hold
// in the cache (RGT-510). An id stays until its token expires, so the quota
// is a number of calls per token lifetime: 1024 allows about 17 calls a
// second with the usual 60 s tokens (and about 0.3 a second with 1 h tokens).
// A busier agent needs a bigger quota (serve --capability-replay-agent-quota)
// or shorter tokens; a quota above the cache size has no effect.
const DefaultReplayAgentQuota = 1024

// replayHighWater is the occupancy (percent of the cache) at which the
// observer is told the cache is getting full.
const replayHighWater = 75

// ReplayEventKind says what a ReplayObserver is told.
type ReplayEventKind int

const (
	// ReplayAgentQuota: an agent reached its quota and a new token of that
	// agent was refused. Other agents are not affected.
	ReplayAgentQuota ReplayEventKind = iota + 1
	// ReplayCacheHigh: the cache passed 75 % of its size.
	ReplayCacheHigh
	// ReplayCacheFull: the cache is full of live ids and a new token (of any
	// agent) was refused.
	ReplayCacheFull
)

// String names the kind.
func (k ReplayEventKind) String() string {
	switch k {
	case ReplayAgentQuota:
		return "agent_quota"
	case ReplayCacheHigh:
		return "cache_high"
	case ReplayCacheFull:
		return "cache_full"
	}
	return "unknown"
}

// ReplayEvent describes a quota or occupancy alarm. It carries no token.
type ReplayEvent struct {
	Kind ReplayEventKind
	// Agent is the agent concerned (the one that hit its quota, or whose token
	// was refused or crossed the high-water mark).
	Agent string
	// Live and Max are the cache occupancy and size; AgentLive and AgentQuota
	// the agent's.
	Live, Max, AgentLive, AgentQuota int
}

// ReplayObserver receives ReplayEvents. It is called without the cache lock
// held, rate-limited by ReplayAlerts (one event per kind and agent per minute,
// a few per kind per minute in all), and must not block the request: hand the
// event to something asynchronous.
type ReplayObserver func(ReplayEvent)

// ReplayGuard wraps a TokenVerifier so every v2 capability token is
// accepted at most once per process (ASVS 3.5.x / RGT-338). A token's id
// (its jti: sha256 of the signed payload, see CapabilityV2Token.TokenID) is
// remembered until the token's own expiry; presenting the same token again
// is ErrReplay.
//
// Semantics, chosen to fail closed:
//   - the token is consumed atomically (Consume), before the hook, policy,
//     rate limit and handler run. A request that is then refused or fails
//     has still used the token: the harness mints a new one. This leaves no
//     window in which two concurrent requests both pass.
//   - expired ids are purged on every accept, so the cache never keeps a
//     dead id. An expired token is refused by the inner verifier before it
//     reaches the cache, so forgetting it cannot enable a replay.
//   - the cache is bounded. When it is full of live ids a NEW token is
//     refused (ErrReplayQuota, not a replay) rather than evicting a live
//     id, because eviction would re-open exactly the replay this guards.
//     Only holders of the signing key can fill it, with tokens that expire
//     on their own.
//   - each agent id may hold at most a quota of live ids (RGT-510,
//     DefaultReplayAgentQuota): an agent that mints tokens for itself in a
//     loop fills its own quota and is refused (fail closed, ErrReplayQuota),
//     while every other agent keeps working. The
//     quota is per agent id as the token states it: a holder of the shared
//     v2 HMAC key can mint tokens under any agent id, so against that holder
//     the quota only raises the cost (it needs a new id per quota); v3
//     Ed25519 tokens are signed by a key the vault holds no secret for, but
//     the key is likewise not tied to one agent id. An observer
//     (WithReplayObserver) is told when an agent hits its quota and when the
//     cache passes 75 %, so the operator sees a flood before it denies
//     anyone.
//   - the identical token string within the same second for the same
//     claims has the same id (the id is a content hash): the second use is
//     refused as a replay. Mint a token per call.
//   - state is in memory: a restart forgets it (a token is then valid
//     again until its expiry; keep TTLs short).
//
// A caller that wants to consume the token LATER (the vault does: only after
// the token's agent, capability, version and context bindings matched the
// request, so a bystander who merely sees a token cannot burn it by
// presenting it as someone else) uses the DeferredConsumer methods:
// VerifyUnconsumed checks without recording, Consume then records. Verify is
// both in one step.
//
// hooks.TwoFactorHook keeps its own, separate cache of ids (RGT-546: the two
// do not see each other's use; a v2 token that passes both is accepted once by
// each, see hooks.TestHookAndVaultReplayGuardKeepSeparateCaches).
type ReplayGuard struct {
	inner TokenVerifier
	max   int
	now   func() time.Time

	quota    int
	observer ReplayObserver

	alerts *ReplayAlerts

	mu      sync.Mutex
	seen    map[string]replayEntry
	perAgnt map[string]int // agent id -> live entries
}

type replayEntry struct {
	exp   int64 // expires_at (unix seconds)
	agent string
}

var _ TokenVerifier = (*ReplayGuard)(nil)
var _ DeferredConsumer = (*ReplayGuard)(nil)

// DeferredConsumer is implemented by verifiers that can split "is this token
// authentic" from "mark it used". A caller that sees it should call
// VerifyUnconsumed first and Consume once the request is known to match the
// token; a refusal from Consume is an ErrReplay.
type DeferredConsumer interface {
	VerifyUnconsumed(token string) (*CapabilityV2Token, error)
	Consume(tok *CapabilityV2Token) error
}

// ReplayGuardOption configures NewReplayGuard.
type ReplayGuardOption func(*ReplayGuard)

// WithReplayCacheSize sets the cache bound (minimum 1).
func WithReplayCacheSize(n int) ReplayGuardOption {
	return func(g *ReplayGuard) {
		if n < 1 {
			n = 1
		}
		g.max = n
	}
}

// WithReplayAgentQuota sets how many live ids one agent may hold (minimum 1;
// default DefaultReplayAgentQuota). A quota above the cache size has no
// effect: the cache bound still applies.
func WithReplayAgentQuota(n int) ReplayGuardOption {
	return func(g *ReplayGuard) {
		if n < 1 {
			n = 1
		}
		g.quota = n
	}
}

// WithReplayObserver sets the observer told about quota and occupancy alarms.
func WithReplayObserver(o ReplayObserver) ReplayGuardOption {
	return func(g *ReplayGuard) { g.observer = o }
}

// WithReplayClock overrides the clock used to purge expired ids.
func WithReplayClock(now func() time.Time) ReplayGuardOption {
	return func(g *ReplayGuard) { g.now = now }
}

// NewReplayGuard wraps inner. A nil inner returns nil.
func NewReplayGuard(inner TokenVerifier, opts ...ReplayGuardOption) *ReplayGuard {
	if inner == nil {
		return nil
	}
	g := &ReplayGuard{inner: inner, max: DefaultReplayCacheSize, quota: DefaultReplayAgentQuota, now: time.Now,
		seen: map[string]replayEntry{}, perAgnt: map[string]int{}}
	for _, o := range opts {
		o(g)
	}
	g.alerts = NewReplayAlerts(g.now)
	return g
}

// Sign implements TokenVerifier (delegates; signing records nothing).
func (g *ReplayGuard) Sign(agentID, capability string, capabilityVersion int, contextBindings map[string]any, ttlSeconds int) (string, error) {
	return g.inner.Sign(agentID, capability, capabilityVersion, contextBindings, ttlSeconds)
}

// Verify implements TokenVerifier: the inner verification first (signature,
// envelope, expiry), then the one-time check.
func (g *ReplayGuard) Verify(token string) (*CapabilityV2Token, error) {
	tok, err := g.VerifyUnconsumed(token)
	if err != nil || tok == nil {
		return tok, err
	}
	if err := g.Consume(tok); err != nil {
		return nil, err
	}
	return tok, nil
}

// VerifyUnconsumed is the inner verification only; nothing is recorded.
func (g *ReplayGuard) VerifyUnconsumed(token string) (*CapabilityV2Token, error) {
	return g.inner.Verify(token)
}

// Consume records tok as used. A token that was already consumed is
// ErrReplay; an agent at its quota, or a cache full of live ids, is
// ErrReplayQuota (the token was NOT used and is not a replay: the caller may
// retry the same token once some entries expire).
func (g *ReplayGuard) Consume(tok *CapabilityV2Token) error {
	var ev *ReplayEvent
	err := func() error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if _, dup := g.seen[tok.TokenID]; dup {
			return newErr(kindReplay, "capability token already used")
		}
		now := g.now().Unix()
		for id, e := range g.seen {
			if e.exp < now {
				g.forget(id, e)
			}
		}
		agent := tok.AgentID
		if g.perAgnt[agent] >= g.quota {
			ev = g.event(ReplayAgentQuota, agent)
			return newErr(kindReplayQuota, "this agent has too many live capability tokens in the replay cache (quota %d); retry after some expire", g.quota)
		}
		if len(g.seen) >= g.max {
			ev = g.event(ReplayCacheFull, agent)
			return newErr(kindReplayQuota, "the replay cache is full of live tokens; retry after some expire")
		}
		g.seen[tok.TokenID] = replayEntry{exp: tok.ExpiresAt, agent: agent}
		g.perAgnt[agent]++
		if len(g.seen)*100 >= g.max*replayHighWater {
			ev = g.event(ReplayCacheHigh, agent)
		}
		return nil
	}()
	if ev != nil && g.observer != nil {
		g.observer(*ev)
	}
	return err
}

// forget removes one entry (the caller holds the lock).
func (g *ReplayGuard) forget(id string, e replayEntry) {
	delete(g.seen, id)
	if g.perAgnt[e.agent]--; g.perAgnt[e.agent] <= 0 {
		delete(g.perAgnt, e.agent)
	}
}

// event builds the observer event if it is not rate-limited (the caller holds
// the lock); nil means "say nothing".
func (g *ReplayGuard) event(kind ReplayEventKind, agent string) *ReplayEvent {
	if g.observer == nil || !g.alerts.Allow(kind, agent) {
		return nil
	}
	return &ReplayEvent{Kind: kind, Agent: agent, Live: len(g.seen), Max: g.max,
		AgentLive: g.perAgnt[agent], AgentQuota: g.quota}
}

// Len returns the number of remembered token ids (tests, metrics).
func (g *ReplayGuard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}

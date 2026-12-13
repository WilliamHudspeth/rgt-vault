package captoken

import (
	"sync"
	"time"
)

// DefaultReplayCacheSize bounds how many live token ids a ReplayGuard keeps.
const DefaultReplayCacheSize = 4096

// DefaultReplayAgentQuota bounds how many live token ids ONE agent may hold
// in the cache (RGT-510): 1/16 of the default cache, so it takes at least
// sixteen agent ids to fill it. Single-use tokens that expire in minutes, one
// per call, stay far below it for any honest agent.
const DefaultReplayAgentQuota = 256

// replayHighWater is the occupancy (percent of the cache) at which the
// observer is told the cache is getting full.
const replayHighWater = 75

// replayAlertEvery rate-limits observer events of one kind (and agent): a
// flooder cannot turn the alarm into a flood of its own.
const replayAlertEvery = 60 * time.Second

// maxAlertKeys bounds the rate-limit table itself; agents beyond it share one
// bucket.
const maxAlertKeys = 1024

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
// held, at most once per kind and agent per minute, and must not block.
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
//     refused (ErrReplay, "replay cache full") rather than evicting a live
//     id, because eviction would re-open exactly the replay this guards.
//     Only holders of the signing key can fill it, with tokens that expire
//     on their own.
//   - each agent id may hold at most a quota of live ids (RGT-510,
//     DefaultReplayAgentQuota): an agent that mints tokens for itself in a
//     loop fills its own quota and is refused (fail closed, "replay quota
//     for this agent reached"), while every other agent keeps working. The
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

	mu      sync.Mutex
	seen    map[string]replayEntry
	perAgnt map[string]int   // agent id -> live entries
	alerted map[string]int64 // rate-limit key -> unix seconds of the last event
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
		seen: map[string]replayEntry{}, perAgnt: map[string]int{}, alerted: map[string]int64{}}
	for _, o := range opts {
		o(g)
	}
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

// Consume records tok as used. A token that was already consumed, an agent
// at its quota, or a cache full of live ids, is ErrReplay.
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
			ev = g.event(ReplayAgentQuota, agent, now)
			return newErr(kindReplay, "replay quota for this agent reached; refusing a new token")
		}
		if len(g.seen) >= g.max {
			ev = g.event(ReplayCacheFull, agent, now)
			return newErr(kindReplay, "replay cache full; refusing a new token")
		}
		g.seen[tok.TokenID] = replayEntry{exp: tok.ExpiresAt, agent: agent}
		g.perAgnt[agent]++
		if len(g.seen)*100 >= g.max*replayHighWater {
			ev = g.event(ReplayCacheHigh, agent, now)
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
func (g *ReplayGuard) event(kind ReplayEventKind, agent string, now int64) *ReplayEvent {
	if g.observer == nil {
		return nil
	}
	key := kind.String() + "/" + agent
	if kind == ReplayCacheHigh {
		key = kind.String() // one alarm for the cache, whoever tipped it
	}
	if _, known := g.alerted[key]; !known && len(g.alerted) >= maxAlertKeys {
		key = kind.String() + "/*"
	}
	if last, ok := g.alerted[key]; ok && now-last < int64(replayAlertEvery/time.Second) {
		return nil
	}
	g.alerted[key] = now
	return &ReplayEvent{Kind: kind, Agent: agent, Live: len(g.seen), Max: g.max,
		AgentLive: g.perAgnt[agent], AgentQuota: g.quota}
}

// Len returns the number of remembered token ids (tests, metrics).
func (g *ReplayGuard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}

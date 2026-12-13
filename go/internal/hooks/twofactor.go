package hooks

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks/pyfmt"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// DefaultReplayCacheSize is TwoFactorHook's replay-cache bound (Python
// _max_cache).
const DefaultReplayCacheSize = 4096

// TwoFactorHook verifies HMAC-signed tokens minted by the harness (python
// TwoFactorHook). The format is chosen by peeking at the payload: v2
// capability tokens ({"v":2,...}) on the capability path, v1 namespace
// tokens otherwise. v3 (Ed25519) tokens are refused with an explicit
// reason (RGT-519): the hook is HMAC-only by design. Every failure is a deny (fail closed); an accepted
// token id is remembered until the cache fills, so a token is accepted at
// most once per process (replay protection).
type TwoFactorHook struct {
	*Base
	secret []byte
	maxTTL int
	now    func() time.Time
	v2     *captoken.HMACTokenVerifier

	seenMu   sync.Mutex
	seen     map[string]int64  // token id -> expires_at
	owner    map[string]string // token id -> agent (RGT-510)
	perAgent map[string]int    // agent -> live ids
	maxCache int
	quota    int
	observer captoken.ReplayObserver
	alerts   *captoken.ReplayAlerts
}

// TwoFactorOption configures NewTwoFactorHook.
type TwoFactorOption func(*TwoFactorHook)

// WithMaxTTL sets max_ttl_seconds for Issue (default 3600).
func WithMaxTTL(seconds int) TwoFactorOption { return func(h *TwoFactorHook) { h.maxTTL = seconds } }

// WithClock overrides the time source (tests and vectors).
func WithClock(now func() time.Time) TwoFactorOption { return func(h *TwoFactorHook) { h.now = now } }

// WithReplayCacheSize overrides the replay-cache bound (minimum 2).
func WithReplayCacheSize(n int) TwoFactorOption {
	return func(h *TwoFactorHook) {
		if n < 2 {
			n = 2
		}
		h.maxCache = n
	}
}

// WithReplayAgentQuota sets how many live ids one agent may hold in the replay
// cache (minimum 1; default captoken.DefaultReplayAgentQuota, RGT-510). An
// agent at its quota is denied until its ids expire; other agents are not
// affected.
func WithReplayAgentQuota(n int) TwoFactorOption {
	return func(h *TwoFactorHook) {
		if n < 1 {
			n = 1
		}
		h.quota = n
	}
}

// WithReplayObserver sets the observer told when an agent hits its quota in the
// hook's replay cache (the same ReplayEvent, rate limits and class of event as
// the vault's capability replay cache; the cache-level kinds are not raised,
// this cache evicts instead of refusing). It must not block.
func WithReplayObserver(o captoken.ReplayObserver) TwoFactorOption {
	return func(h *TwoFactorHook) { h.observer = o }
}

// NewTwoFactorHook returns a hook for the shared secret (at least 32 bytes;
// copied).
func NewTwoFactorHook(sharedSecret []byte, opts ...TwoFactorOption) (*TwoFactorHook, error) {
	if len(sharedSecret) < captoken.MinSecretLen {
		return nil, validationErr("shared_secret must be at least 32 bytes of random material.")
	}
	h := &TwoFactorHook{
		Base:     NewBase("two_factor"),
		secret:   append([]byte(nil), sharedSecret...),
		maxTTL:   captoken.DefaultMaxTTLSeconds,
		now:      time.Now,
		seen:     map[string]int64{},
		owner:    map[string]string{},
		perAgent: map[string]int{},
		maxCache: DefaultReplayCacheSize,
		quota:    captoken.DefaultReplayAgentQuota,
	}
	for _, o := range opts {
		o(h)
	}
	v2, err := captoken.NewHMACTokenVerifier(h.secret, captoken.WithClock(func() time.Time { return h.now() }))
	if err != nil {
		return nil, err
	}
	h.v2 = v2
	h.alerts = captoken.NewReplayAlerts(func() time.Time { return h.now() })
	return h, nil
}

// Issue mints a v1 token for agent/namespace/capabilities valid for
// ttlSeconds (1..max TTL) and returns it in compact form, SIGNED WITH THE
// SHARED SECRET. (Python's issue().to_compact() signs with an empty key and
// so produces tokens its own consult rejects; that bug is not ported.)
func (h *TwoFactorHook) Issue(agent, namespace string, capabilities []string, ttlSeconds int) (string, *captoken.CapabilityToken, error) {
	tok, err := captoken.IssueCapabilityToken(agent, namespace, capabilities, ttlSeconds, h.maxTTL, h.now())
	if err != nil {
		return "", nil, err
	}
	s, err := tok.ToCompact(h.secret)
	if err != nil {
		return "", nil, err
	}
	return s, tok, nil
}

// IssueV2 mints a v2 capability token with the same shared secret (the
// harness side of HMACTokenVerifier.sign).
func (h *TwoFactorHook) IssueV2(agentID, capability string, capabilityVersion int, bindings map[string]any, ttlSeconds int) (string, error) {
	return h.v2.Sign(agentID, capability, capabilityVersion, bindings, ttlSeconds)
}

// Verifier returns the hook's v2 verifier, so the vault can share the trust
// anchor (vault.Config.TokenVerifier).
func (h *TwoFactorHook) Verifier() captoken.TokenVerifier { return h.v2 }

// Consult verifies the presented token (python TwoFactorHook.consult).
func (h *TwoFactorHook) Consult(_ context.Context, req vault.HookRequest) (vault.HookResponse, error) {
	if req.CapabilityToken == "" {
		return deny("no capability_token presented"), nil
	}
	// RGT-519: v3 (Ed25519) tokens are not supported here and are refused
	// explicitly. The hook holds only the shared HMAC secret, so it could
	// verify a v3 token only by also being given the issuer's public keys,
	// and the vault's verifier (serve --harness-pubkey-file) already does
	// that with its own replay guard (a separate cache from this hook's, so
	// nothing is consumed twice by mistake). Without this
	// check a v3 token would fall through to the v1 parser and be refused
	// as a bad v1 signature, which is correct but misleading.
	if v, verr := captoken.PayloadVersion(req.CapabilityToken); verr == nil && v == captoken.TokenFormatVersionEd25519 {
		return deny("v3 (Ed25519) capability tokens are not supported by the 2FA hook; " +
			"the vault verifies them (serve --harness-pubkey-file)"), nil
	}
	format, err := captoken.TokenFormat(req.CapabilityToken)
	if err != nil {
		return deny("malformed capability_token"), nil
	}
	if format == 2 {
		return h.consultV2(req), nil
	}
	return h.consultV1(req), nil
}

func (h *TwoFactorHook) consultV1(req vault.HookRequest) vault.HookResponse {
	tok, err := captoken.ParseV1(req.CapabilityToken, h.secret)
	if err != nil {
		// captoken carries Python's reason strings ("malformed
		// capability_token", "capability_token base64 decode failed",
		// "capability_token signature invalid", "capability_token payload
		// invalid: ...").
		return deny(pyfmt.TokenErrorMessage(err))
	}
	if tok.Agent != req.Agent {
		return deny(fmt.Sprintf("capability_token bound to agent %s, caller claimed %s", pyfmt.Repr(tok.Agent), pyfmt.Repr(req.Agent)))
	}
	if !tok.Covers(req.Operation, req.Namespace, h.now()) {
		return deny(fmt.Sprintf("capability_token does not cover %s on %s", req.Operation, req.Namespace))
	}
	return h.accept(tok.Agent, tok.TokenID, tok.ExpiresAt, "v1 token valid")
}

func (h *TwoFactorHook) consultV2(req vault.HookRequest) vault.HookResponse {
	if !req.IsCapability() {
		return deny("v2 capability_token presented on a non-capability op; v2 tokens only authorize capability execution")
	}
	tok, err := h.v2.Verify(req.CapabilityToken)
	if err != nil {
		switch {
		case errors.Is(err, captoken.ErrExpired):
			return deny("v2 token expired")
		case errors.Is(err, captoken.ErrSignature):
			return deny("v2 token signature invalid")
		case errors.Is(err, captoken.ErrMalformed), errors.Is(err, captoken.ErrVersion):
			return deny("v2 token malformed: " + pyfmt.TokenErrorClass(err))
		default:
			return deny("v2 token rejected: " + pyfmt.TokenErrorClass(err) + ": " + pyfmt.TokenErrorMessage(err))
		}
	}
	if tok.AgentID != req.Agent {
		return deny(fmt.Sprintf("v2 token bound to agent %s, caller claimed %s", pyfmt.Repr(tok.AgentID), pyfmt.Repr(req.Agent)))
	}
	if tok.Capability != req.Capability {
		return deny(fmt.Sprintf("v2 token authorizes %s, request asked for %s", pyfmt.Repr(tok.Capability), pyfmt.Repr(req.Capability)))
	}
	if tok.CapabilityVersion != req.CapabilityVersion {
		return deny(fmt.Sprintf("v2 token capability_version=%d, request asked for %d", tok.CapabilityVersion, req.CapabilityVersion))
	}
	payload, _ := req.Payload.(map[string]any)
	if payload == nil {
		payload = map[string]any{}
	}
	if err := pyfmt.CheckContext(tok, payload); err != nil {
		return deny("v2 token context binding failed: " + err.Error())
	}
	return h.accept(tok.AgentID, tok.TokenID, tok.ExpiresAt, "v2 token valid")
}

// accept is the bounded replay cache shared by v1 and v2 (python
// _accept_token): expired ids are purged on every call; when still full,
// the earliest-expiring half of the entries of the agent holding the most is
// dropped (an evicted, still-valid id can then be replayed: the documented
// trade-off of an in-process cache; the signature check stays authoritative).
//
// RGT-510: each agent may hold at most h.quota live ids; one more is denied
// ("replay quota reached") without touching the cache, so an agent that mints
// tokens for itself in a loop fills only its own quota and cannot make the
// cache evict another agent's ids. Eviction on a full cache takes the
// heaviest agent's entries, not a global half, for the same reason.
func (h *TwoFactorHook) accept(agent, tokenID string, expiresAt int64, reason string) vault.HookResponse {
	resp, ev := h.acceptLocked(agent, tokenID, expiresAt, reason)
	if ev != nil && h.observer != nil {
		h.observer(*ev) // after the lock: the observer may be slow
	}
	return resp
}

func (h *TwoFactorHook) acceptLocked(agent, tokenID string, expiresAt int64, reason string) (vault.HookResponse, *captoken.ReplayEvent) {
	h.seenMu.Lock()
	defer h.seenMu.Unlock()
	// Go-only hardening: Python evicts BEFORE the duplicate check, so
	// replaying a cached id into a full cache could evict that id and be
	// accepted. Check first, then purge expired ids, then evict.
	if _, dup := h.seen[tokenID]; dup {
		return deny("capability_token replay detected"), nil
	}
	// Purge expired ids on every accept (at most maxCache entries, so this
	// is cheap), so stale ids never pile up until the cache is full. An
	// expired token is rejected by its own expiry check before it reaches
	// the cache, so forgetting it cannot enable a replay.
	now := h.now().Unix()
	for id, exp := range h.seen {
		if exp > 0 && exp < now {
			h.forget(id)
		}
	}
	if h.perAgent[agent] >= h.quota {
		var ev *captoken.ReplayEvent
		if h.observer != nil && h.alerts.Allow(captoken.ReplayAgentQuota, agent) {
			ev = &captoken.ReplayEvent{Kind: captoken.ReplayAgentQuota, Agent: agent, Live: len(h.seen), Max: h.maxCache,
				AgentLive: h.perAgent[agent], AgentQuota: h.quota}
		}
		return deny("capability_token replay quota reached for this agent"), ev
	}
	if len(h.seen) >= h.maxCache {
		// The heaviest agent pays (ties: the smaller agent id, so the choice
		// is deterministic).
		heavy, most := "", -1
		for a, n := range h.perAgent {
			if n > most || (n == most && a < heavy) {
				heavy, most = a, n
			}
		}
		ids := make([]string, 0, most)
		for id, a := range h.owner {
			if a == heavy {
				ids = append(ids, id)
			}
		}
		// exp <= 0 never expires: evict those last.
		key := func(id string) int64 {
			if e := h.seen[id]; e > 0 {
				return e
			}
			return math.MaxInt64
		}
		sort.Slice(ids, func(i, j int) bool {
			if ki, kj := key(ids[i]), key(ids[j]); ki != kj {
				return ki < kj
			}
			return ids[i] < ids[j]
		})
		n := h.maxCache / 2
		if n > len(ids) {
			n = len(ids)
		}
		for _, id := range ids[:n] {
			h.forget(id)
		}
	}
	h.seen[tokenID] = expiresAt
	h.owner[tokenID] = agent
	h.perAgent[agent]++
	return vault.HookResponse{Decision: vault.HookAllow, Reason: reason, Extra: map[string]any{"token_id": tokenID}}, nil
}

// forget removes one replay-cache entry (the caller holds seenMu).
func (h *TwoFactorHook) forget(id string) {
	a := h.owner[id]
	delete(h.seen, id)
	delete(h.owner, id)
	if h.perAgent[a]--; h.perAgent[a] <= 0 {
		delete(h.perAgent, a)
	}
}

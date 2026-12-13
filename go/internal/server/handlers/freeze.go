package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// ErrVaultFrozen is the refusal of every vault operation and agent call
// while the operator's kill switch is on (RGT-540): 503
// {"error":"VaultFrozen","detail":"the vault is frozen by the operator"}.
var ErrVaultFrozen = errors.New("the vault is frozen by the operator")

// frozenError is the AppError of ErrVaultFrozen.
func frozenError() *AppError {
	return newAppError(http.StatusServiceUnavailable, "VaultFrozen", ErrVaultFrozen.Error())
}

// frozen reports whether the kill switch is on. No Frozen function means
// no kill switch (embedding, older tests).
func (h *Handlers) frozen() bool { return h.Frozen != nil && h.Frozen() }

// allowedWhileFrozen lists the routes that keep working while frozen. None
// of them reads, writes or uses a secret, runs a capability or approves a
// request; they let the operator investigate and clean up:
//
//	GET  /healthz                (shows "frozen": true to an audit token)
//	GET  /crossdomain.xml, /clientaccesspolicy.xml
//	GET  /v1/audit, POST /v1/audit/verify   (audit or operator scope)
//	GET  /v1/requests                        (operator; empty while frozen)
//	POST /v1/requests/{id}/deny              (operator)
//
// Everything else, including approve, rotate and the capability and action
// listings an agent calls, is refused with 503 VaultFrozen.
func allowedWhileFrozen(r *http.Request) bool {
	p := r.URL.Path
	switch r.Method {
	case http.MethodGet:
		switch p {
		case "/healthz", "/crossdomain.xml", "/clientaccesspolicy.xml", "/v1/audit", "/v1/requests":
			return true
		}
	case http.MethodPost:
		if p == "/v1/audit/verify" {
			return true
		}
		if rest, ok := strings.CutPrefix(p, "/v1/requests/"); ok {
			id, tail, ok := strings.Cut(rest, "/")
			return ok && id != "" && tail == "deny"
		}
	}
	return false
}

// FreezeGate refuses every request but the allowedWhileFrozen ones while
// the vault is frozen. It runs after authentication and the request audit
// row, so an unauthenticated caller still gets 401 (the freeze state is not
// public) and every refused call is in the audit chain. The vault itself
// also refuses every hooked operation while frozen (defence in depth), and
// the handlers re-check before a leased secret leaves the process.
func (h *Handlers) FreezeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.frozen() && !allowedWhileFrozen(r) {
			h.recordFrozenHoneytoken(r)
			writeError(w, r, frozenError())
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Error precedence while frozen (documented, TestFreezeErrorPrecedence):
//
//  1. Middleware refusals before the gate keep their status: a bad method
//     or path, 401 for a missing or wrong token, 429 for too many auth
//     failures, and 403 when the token's scopes do not cover the route
//     (the auth middleware's route-scope table). None of these reveals the
//     freeze, and none reaches a vault operation.
//  2. FreezeGate: every other request outside allowedWhileFrozen gets 503
//     VaultFrozen, before the handler's own checks (body parsing,
//     validation, field-level scope), so a frozen vault answers one thing
//     to every agent call it would otherwise serve.
//  3. The allowed routes (audit, approval list, deny) answer exactly as
//     when not frozen, errors included: they use writeError, never fail.
//  4. fail (below) only applies to operation handlers, and only matters for
//     a request that passed the gate just before the freeze began: whatever
//     it then fails with (a refusal by the frozen hook, a denied approval,
//     or an ordinary client error) is reported as the freeze.
//
// fail writes err, as VaultFrozen when the vault is frozen by now: a
// request that passed the gate just before the freeze and was then refused
// by the vault (its hook, the approval queue being emptied) reports the
// freeze, not a policy denial.
func (h *Handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.frozen() {
		err = frozenError()
	}
	writeError(w, r, err)
}

// maxFrozenBodyScan bounds the bytes read from a request body to find the
// secret name for the honeytoken record below. The server's own body limit
// (1 MiB by default) applies first; this is only a second bound. The whole
// body is scanned, not a prefix: JSON field order is the caller's choice, and
// a large "value" before "name" must not hide the name.
const maxFrozenBodyScan = 8 << 20

// scanTopLevel reads the top-level members of a JSON object and returns the
// string values of the wanted keys (the last one wins, as in encoding/json;
// a wanted key whose value is not a string is absent). It streams: members it
// does not want are skipped as they are read, so field order and size do not
// matter. A malformed or truncated body yields what was read before the fault.
func scanTopLevel(body io.Reader, want ...string) map[string]string {
	out := map[string]string{}
	if body == nil {
		return out
	}
	dec := json.NewDecoder(io.LimitReader(body, maxFrozenBodyScan))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return out
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return out
		}
		key, _ := kt.(string)
		wanted := false
		for _, w := range want {
			wanted = wanted || w == key
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return out
		}
		if !wanted {
			continue
		}
		var str string
		if json.Unmarshal(v, &str) == nil {
			out[key] = str
		} else {
			delete(out, key)
		}
	}
	return out
}

// recordFrozenHoneytoken keeps the honeytoken tripwire working during a
// freeze (review M-3): the vault refuses a frozen request before its own
// honeytoken check runs, so for the routes that trigger a honeytoken when
// the vault is not frozen (lease, use, fingerprint, set, revoke) the gate records the
// same HONEYTOKEN_TRIGGERED row first and raises a security event. The
// caller's answer does not change: the same 503 VaultFrozen as any other
// frozen request.
func (h *Handlers) recordFrozenHoneytoken(r *http.Request) {
	if h.Vault == nil {
		return
	}
	p, _ := PrincipalFromContext(r.Context())
	agent, purpose := p.Agent, ""
	var ns, name string
	if r.Method == http.MethodPost && strings.TrimSuffix(r.URL.Path, "/") == "/v1/secrets" {
		// set (RGT-548): the name is in the body, wherever the caller put it.
		body := scanTopLevel(r.Body, "name", "namespace", "agent", "purpose")
		nm, ok := body["name"]
		if !ok {
			return
		}
		ns, name = vault.DefaultNamespace, nm
		if v, ok := body["namespace"]; ok {
			ns = v
		}
		if p.Legacy { // the handler's subject: the claimed agent, else "cli"
			agent = "cli"
			if v, ok := body["agent"]; ok {
				agent = v
			}
		}
		if v := body["purpose"]; v != "" {
			purpose = v
		} else {
			purpose = "write"
		}
	} else {
		rest, ok := strings.CutPrefix(r.URL.Path, "/v1/secrets/")
		if !ok {
			return
		}
		parts := strings.Split(strings.TrimSuffix(rest, "/"), "/")
		switch {
		case r.Method == http.MethodGet && len(parts) == 2:
			purpose = "fingerprint"
			if agent == "" { // the legacy shared token has no caller identity
				agent = vault.SystemAgent
			}
		case r.Method == http.MethodPost && len(parts) == 3 && parts[2] == "revoke":
			// RGT-548: the agent is ?agent= (legacy: self-asserted), else the token's.
			purpose = "revoke"
			if p.Legacy {
				agent = vault.SystemAgent
				if q := r.URL.Query()["agent"]; len(q) > 0 {
					agent = q[0]
				}
			}
		case r.Method == http.MethodPost && len(parts) == 3 && (parts[2] == "use" || parts[2] == "lease"):
			body := scanTopLevel(r.Body, "agent", "purpose")
			if p.Legacy { // the handler's subject: the claimed agent; lease defaults to "cli"
				v, claimed := body["agent"]
				switch {
				case claimed:
					agent = v
				case parts[2] == "lease":
					agent = "cli"
				default:
					return // use without an agent is a 422 before any vault call, not a touch
				}
			}
			if v, ok := body["purpose"]; ok {
				purpose = v
			} else if parts[2] == "lease" {
				purpose = LeasePurposeDefault
			}
		default:
			return
		}
		ns, name = parts[0], parts[1]
	}
	// The vault writes the row; the alert below carries the token and address,
	// so the vault's own alert is switched off for this call.
	ctx := vault.WithoutHoneytokenAlert(context.WithoutCancel(r.Context()))
	// Read-only lookup first (round-3 LOW-3): an ordinary request while
	// frozen is never charged to any limiter, so a freeze cannot use up an
	// agent's lease budget or hide a later decoy hit.
	if isHoney, err := h.Vault.IsHoneytoken(ctx, ns, name); err != nil || !isHoney {
		if err != nil {
			logging.For("freeze").Warn("honeytoken lookup while frozen failed", slog.String("error", LogSafe(err.Error())))
		}
		return
	}
	// Bound a decoy flood: at most frozenHoneyLimit rows per agent per
	// window, from a limiter of its own (the lease limiter is untouched).
	limitKey := p.Agent
	if limitKey == "" {
		limitKey = agent
	}
	if !h.frozenHoneyLimiter().Allow(limitKey) {
		return
	}
	hit, err := h.Vault.RecordHoneytokenAccess(ctx, ns, name, agent, purpose)
	if err != nil {
		logging.For("freeze").Warn("honeytoken check while frozen failed", slog.String("error", LogSafe(err.Error())))
	}
	if !hit {
		return
	}
	// One security event per token per coalescing window: a flood must not
	// crowd the freeze events out of the webhook.
	emit, suppressed := h.events.allow(p.TokenID + "|frozen-honeytoken")
	if !emit {
		return
	}
	detail := "honeytoken secret=" + ns + "/" + name + " accessed while the vault is frozen (token=" + p.TokenID + " ip=" + ClientIP(r) + ")"
	if err != nil {
		detail += "; the audit row could not be written"
	}
	h.notify(ctx, approval.Event{Kind: approval.EventHoneytoken, Agent: agent,
		Detail: detail + suppressedSuffix(suppressed), Time: time.Now()})
}

// frozenHoneyLimit bounds the HONEYTOKEN_TRIGGERED rows one agent can cause
// while the vault is frozen (per frozenHoneyWindow), like the lease limit
// bounds them when it is not.
const (
	frozenHoneyLimit  = vault.DefaultRateLimit
	frozenHoneyWindow = vault.DefaultRateWindow
)

func (h *Handlers) frozenHoneyLimiter() *vault.RateLimiter {
	h.frozenHoneyOnce.Do(func() {
		if h.frozenHoney == nil {
			h.frozenHoney = vault.NewRateLimiter(frozenHoneyLimit, frozenHoneyWindow)
		}
	})
	return h.frozenHoney
}

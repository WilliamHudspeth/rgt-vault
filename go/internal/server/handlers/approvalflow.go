package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// Approval hardening (batch H2). The operator endpoints write one audit row
// per refused code and notify (log line, optional webhook); an approval can
// never come from the token that made the request; set / rotate / revoke can
// be put behind the same approval broker as reads.
//
// Audit event names (details never contain a TOTP code, a token or a value).
const (
	// EventApprovalApproved: an operator approved a request.
	EventApprovalApproved = "APPROVAL_APPROVED"
	// EventApprovalDenied is written by the vault for a denied read; the
	// handlers write it for a denied gated set / rotate / revoke.
	EventApprovalDenied = "APPROVAL_DENIED"
)

// gatedOps is the set of mutating operations that need approval.
type gatedOps map[approval.GatedOp]bool

// SetGatedOps configures which of set, rotate and revoke wait for operator
// approval before they run (--require-approval-for). Call it before serving.
// The server stack guarantees a Broker whenever the list is not empty; if one
// is missing anyway, every gated operation is refused (fail closed).
func (h *Handlers) SetGatedOps(ops []approval.GatedOp) {
	h.gated = gatedOps{}
	for _, o := range ops {
		h.gated[o] = true
	}
}

// notify delivers a security event: the configured Notifier, else a log line.
func (h *Handlers) notify(ctx context.Context, e approval.Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	n := h.Notifier
	if n == nil {
		n = approval.LogNotifier{}
	}
	n.Notify(ctx, e)
}

// safeID returns id for an audit row or log line when it is a plain request
// id (letters, digits, '-', '_', at most 64), else a fixed placeholder: the id
// comes from the URL.
func safeID(id string) string {
	if id == "" || len(id) > 64 {
		return "<invalid>"
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "<invalid>"
		}
	}
	return id
}

func agentCol(p auth.Principal) sql.NullString {
	if p.Agent == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: p.Agent, Valid: true}
}

// auditEvent writes an audit row and logs (never fails the caller) when it
// cannot: the refusal being reported has already happened.
func (h *Handlers) auditEvent(r *http.Request, event string, secret sql.NullString, details string, agent sql.NullString) {
	if h.Vault == nil {
		return
	}
	// A client that hangs up must not cancel the record of a security event.
	if err := h.Vault.Audit(context.WithoutCancel(r.Context()), event, secret, details, agent); err != nil {
		logging.For("audit").Error("writing audit row failed", slog.String(logging.FieldEvent, event), slog.String("error", LogSafe(err.Error())))
	}
}

// reportApprovalFailure audits and notifies a refused approve call and
// returns the error to answer with (after setting Retry-After when throttled).
func (h *Handlers) reportApprovalFailure(w http.ResponseWriter, r *http.Request, p auth.Principal, id string, err error) error {
	base := "request=" + safeID(id) + " token=" + p.TokenID + " ip=" + ClientIP(r)
	ev := approval.Event{RequestID: safeID(id), Operator: p.TokenID}
	row := func(kind approval.EventKind, extra string) {
		ev.Kind, ev.Detail = kind, base+extra
		// Repeats of the noisy kinds from one token are coalesced into one
		// row + one notification per window with a count; the kinds that
		// matter (lockout, auto-deny) are naturally rare and never coalesced.
		if kind == approval.EventThrottled || kind == approval.EventSeparation || kind == approval.EventVerifierUnavailable {
			emit, n := h.events.allow(p.TokenID + "|" + string(kind))
			if !emit {
				return
			}
			ev.Detail += suppressedSuffix(n)
		}
		h.auditEvent(r, string(kind), sql.NullString{}, ev.Detail, agentCol(p))
		h.notify(context.WithoutCancel(r.Context()), ev)
	}

	var ce *approval.CodeError
	var te *approval.ThrottleError
	var ue *approval.UnavailableError
	switch {
	case errors.As(err, &ce):
		kind := approval.EventBadCode
		if ce.Replay {
			kind = approval.EventCodeReplay
		}
		row(kind, fmt.Sprintf(" attempt=%d/%d", ce.Attempt, ce.Limit))
		if ce.RequestDenied {
			row(approval.EventAutoDenied, fmt.Sprintf(" reason=%d invalid codes", ce.Attempt))
		}
		if ce.OperatorLocked {
			row(approval.EventLockout, " reason=operator reached the bad-code limit")
		}
	case errors.As(err, &te):
		w.Header().Set("Retry-After", strconv.Itoa(int(te.RetryAfter.Seconds())+1))
		row(approval.EventThrottled, " reason=operator locked out")
	case errors.Is(err, approval.ErrVerifierUnavailable):
		if errors.As(err, &ue) && ue.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(ue.RetryAfter.Seconds())+1))
		}
		row(approval.EventVerifierUnavailable, " reason=TOTP verifier state unusable; code not counted")
	case errors.Is(err, approval.ErrSeparationOfDuties):
		row(approval.EventSeparation, " reason=requester cannot approve its own request")
	case errors.Is(err, approval.ErrInvalidTOTP):
		row(approval.EventBadCode, " reason=code missing")
	}
	return err
}

// gate puts a mutating operation behind the approval broker when it is
// configured for it. It returns false after writing the response.
//
// Order: only requests the ABAC policy would allow reach the operator (a
// denied one falls through so the vault denies and audits it as usual), then
// the broker is consulted with the request pinned to the calling token.
// require2FA makes the operator supply a TOTP code (the secret's flag, or
// the new version's). A denial, a timeout and a cancelled request are all 403.
func (h *Handlers) gate(w http.ResponseWriter, r *http.Request, op approval.GatedOp, agent, namespace, name, purpose string, require2FA bool, abacPurpose, abacAction string) (context.Context, bool) {
	ctx := r.Context()
	if !h.gated[op] {
		return ctx, true
	}
	if h.Broker == nil {
		writeError(w, r, newAppError(http.StatusConflict, "Conflict", "approval is required for "+string(op)+" but no approval broker is active"))
		return ctx, false
	}
	// Validate before anything reaches the operator's queue: the request
	// fields are shown on the operator's screen.
	if err := vault.ValidateRequestFields(namespace, name, agent, purpose); err != nil {
		h.fail(w, r, err)
		return ctx, false
	}
	// Rate limit BEFORE parking, like the read path does: one agent token
	// must not be able to bury the operator's queue.
	if err := h.Vault.AllowGated(r.Context(), name, agent); err != nil {
		h.fail(w, r, err)
		return ctx, false
	}
	if abacAction != "" && !h.Vault.PolicyAllows(agent, namespace, abacPurpose, abacAction) {
		return ctx, true // the vault refuses and audits it
	}
	// A decoy (RGT-548, review LOW-4). It is parked like any other name, so
	// that the wait cannot tell it apart: a set of a new name and a set of a
	// decoy both wait for the operator, a revoke likewise. The wire trips
	// now (audit row and alert) rather than after the operator's answer, and
	// the vault does not trip a second time when the approved operation runs.
	// An approved decoy set is still refused (nothing can be stored under a
	// decoy's name) and an approved decoy revoke is a no-op. The operator
	// sees the entry flagged as a decoy in `requests list` (ListRequests).
	// A failed lookup is logged and the request goes on as for any name (the
	// vault looks again when the approved operation runs, and refuses with
	// its own error if it still cannot); it never silently skips the check.
	hit, err := h.Vault.IsHoneytoken(ctx, namespace, name)
	if err != nil {
		logging.For("approval").Warn("honeytoken lookup before approval failed, the vault checks again when it runs",
			slog.String(logging.FieldEvent, string(op)), slog.String("error", LogSafe(err.Error())))
	} else if hit && (op == approval.OpSet || op == approval.OpRevoke) {
		trip := purpose
		if trip == "" {
			trip = "revoke"
			if op == approval.OpSet {
				trip = "write"
			}
		}
		// The mark that stops the vault from tripping a second time is set
		// only once the row is really written: a failed write is retried once
		// and, if it still fails, left to the vault to write when (and if) the
		// approved operation runs.
		_, rerr := h.Vault.RecordHoneytokenAccess(context.WithoutCancel(ctx), namespace, name, agent, trip)
		if rerr != nil {
			_, rerr = h.Vault.RecordHoneytokenAccess(context.WithoutCancel(ctx), namespace, name, agent, trip)
		}
		if rerr != nil {
			logging.For("approval").Error("the HONEYTOKEN_TRIGGERED row could not be written before approval; the vault writes it when the operation runs",
				slog.String(logging.FieldEvent, string(op)), slog.String("error", LogSafe(rerr.Error())))
		} else {
			ctx = vault.WithHoneytokenRecorded(ctx)
		}
	}
	req := approval.NewRequest(agent, namespace, name, purpose,
		approval.WithAction(string(op)), approval.With2FA(require2FA))
	if id, ok := approval.RequesterFrom(r.Context()); ok {
		req.Requester = id
	}
	if h.frozen() { // never park a request while frozen (RGT-540)
		h.fail(w, r, ErrVaultFrozen)
		return ctx, false
	}
	ticket, err := h.Broker.Submit(req)
	if err != nil {
		if errors.Is(err, approval.ErrTooManyPending) {
			p, _ := PrincipalFromContext(r.Context())
			ev := approval.Event{Kind: approval.EventQueueFull, Agent: agent, Operator: p.TokenID,
				Detail: "token=" + p.TokenID + " ip=" + ClientIP(r) + " op=" + string(op) + " reason=pending request cap reached"}
			if emit, n := h.events.allow(p.TokenID + "|" + string(ev.Kind)); emit {
				ev.Detail += suppressedSuffix(n)
				h.auditEvent(r, string(ev.Kind), store.Name(name), ev.Detail, sql.NullString{String: agent, Valid: agent != ""})
				h.notify(context.WithoutCancel(r.Context()), ev)
			}
		}
		h.fail(w, r, err)
		return ctx, false
	}
	d := ticket.Wait(r.Context())
	if d.Allowed && !h.frozen() {
		return ctx, true
	}
	if d.Allowed { // approved, but the vault froze meanwhile
		d.Allowed, d.Reason = false, ErrVaultFrozen.Error()
	}
	h.auditEvent(r, EventApprovalDenied, store.Name(name),
		fmt.Sprintf("Agent: %s, Namespace: %s, Action: %s, Reason: %s", agent, namespace, op, d.Reason), sql.NullString{String: agent, Valid: agent != ""})
	h.fail(w, r, newAppError(http.StatusForbidden, "PolicyDeniedError",
		fmt.Sprintf("approval denied for %s of '%s' (%s): %s", op, name, namespace, d.Reason)))
	return ctx, false
}

// eventCoalesceWindow: at most one audit row and one notification per
// (token, event kind) per window for the noisy kinds.
const eventCoalesceWindow = 10 * time.Second

const maxCoalesceKeys = 4096

type coalesceEntry struct {
	last       time.Time
	suppressed int
}

// eventLimiter coalesces repeated events. The zero value is ready.
type eventLimiter struct {
	mu  sync.Mutex
	m   map[string]*coalesceEntry
	now func() time.Time // tests
}

// allow reports whether the event with this key should be emitted now, and
// how many identical events were suppressed since the last emission.
func (l *eventLimiter) allow(key string) (emit bool, suppressed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now
	if l.now != nil {
		now = l.now
	}
	t := now()
	if l.m == nil {
		l.m = map[string]*coalesceEntry{}
	}
	e := l.m[key]
	if e != nil && t.Sub(e.last) < eventCoalesceWindow {
		e.suppressed++
		return false, 0
	}
	if e == nil {
		if len(l.m) >= maxCoalesceKeys {
			for k, old := range l.m { // drop entries whose window passed
				if t.Sub(old.last) >= eventCoalesceWindow {
					delete(l.m, k)
				}
			}
		}
		if len(l.m) >= maxCoalesceKeys {
			return true, 0 // table full of live keys: emit, never lose an alert
		}
		e = &coalesceEntry{}
		l.m[key] = e
	}
	n := e.suppressed
	e.last, e.suppressed = t, 0
	return true, n
}

func suppressedSuffix(n int) string {
	if n <= 0 {
		return ""
	}
	return " suppressed=" + strconv.Itoa(n)
}

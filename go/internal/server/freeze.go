package server

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server/handlers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// Audit actions and security event kinds of the kill switch (RGT-540).
// They are new action names: no existing audit row text changes.
const (
	// EventVaultFrozen: the vault went from serving to frozen.
	EventVaultFrozen = "VAULT_FROZEN"
	// EventVaultUnfrozen: the vault went from frozen to serving.
	EventVaultUnfrozen = "VAULT_UNFROZEN"
	// EventUnfreezeRefused: an unfreeze signal arrived while the freeze
	// file still asserts the freeze, so the vault stays frozen.
	EventUnfreezeRefused = "VAULT_UNFREEZE_REFUSED"
)

// DefaultFreezePoll is how often the freeze controller checks the freeze
// file for a transition (audit row, security event, pending approvals
// denied). Requests do not wait for it: every request checks the file
// itself.
const DefaultFreezePoll = time.Second

// FrozenReason is the reason a pending approval gets when the vault
// freezes, and the detail of every refused request.
const FrozenReason = "the vault is frozen by the operator"

// FreezeController is the kill switch of a served vault (RGT-540).
//
// The vault is frozen while EITHER source asserts it:
//
//   - the freeze file exists (checked with lstat on every request; an
//     error other than "does not exist" also counts as frozen), or
//   - the in-memory flag is set (SIGUSR1, or Freeze).
//
// Unfreeze (SIGUSR2) clears only the in-memory flag: it never overrides a
// freeze file that is still there (the refusal is logged, audited and
// reported). Removing the file ends only the file's freeze: a freeze set
// by signal stays until SIGUSR2. Nothing reachable over HTTP or MCP can
// unfreeze: there is no endpoint for it.
//
// On every transition the controller writes an audit row
// (VAULT_FROZEN / VAULT_UNFROZEN) and sends a security event; on the way
// in it denies every pending approval request. While frozen it keeps
// denying any request that reached the approval queue (a request that was
// already past the HTTP gate when the freeze began).
type FreezeController struct {
	hook     hooks.Hook
	vault    *vault.Vault
	broker   *approval.Broker
	notifier approval.Notifier
	logf     func(format string, args ...any)
	interval time.Duration

	mu   sync.Mutex // serialises transitions (check)
	last bool
	stop chan struct{}
	done chan struct{}

	life    sync.Mutex // guards started / closed (Close before start must not hang)
	started bool
	closed  bool
}

func newFreezeController(h hooks.Hook, v *vault.Vault, b *approval.Broker, n approval.Notifier, interval time.Duration) *FreezeController {
	if interval <= 0 {
		interval = DefaultFreezePoll
	}
	if n == nil {
		n = approval.LogNotifier{}
	}
	return &FreezeController{hook: h, vault: v, broker: b, notifier: n, logf: logging.AsLogf(nil), interval: interval,
		stop: make(chan struct{}), done: make(chan struct{})}
}

// Frozen reports whether the vault is frozen right now (fail closed: a
// freeze file that cannot be checked counts as present).
func (c *FreezeController) Frozen() bool {
	if c == nil {
		return false
	}
	return c.hook.Frozen()
}

// FreezeFile is the configured freeze file ("" if none).
func (c *FreezeController) FreezeFile() string {
	if c == nil {
		return ""
	}
	return c.hook.FreezeFile()
}

// Freeze sets the in-memory freeze (SIGUSR1). It takes effect at once.
func (c *FreezeController) Freeze(reason string) { c.hook.Freeze(reason) }

// Unfreeze clears the in-memory freeze (SIGUSR2). A freeze file that still
// exists keeps the vault frozen.
func (c *FreezeController) Unfreeze(reason string) { c.hook.Unfreeze(reason) }

// start records the initial state (audited when frozen at start-up),
// registers the hook callback and starts the poller.
func (c *FreezeController) start(ctx context.Context) {
	c.hook.OnFreezeChange(func(frozen bool, reason string) {
		c.check(context.WithoutCancel(ctx), reason, !frozen)
	})
	c.mu.Lock()
	c.last = c.hook.Frozen()
	c.mu.Unlock()
	if c.last {
		c.transition(ctx, true, "frozen at start-up ("+c.sourceText()+")")
	}
	c.life.Lock()
	defer c.life.Unlock()
	if c.closed {
		return
	}
	c.started = true
	go c.run(context.WithoutCancel(ctx))
}

func (c *FreezeController) run(ctx context.Context) {
	defer close(c.done)
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			c.check(ctx, "", false)
		}
	}
}

// Close stops the poller and waits for it. It is safe to call more than
// once, and before start (then there is nothing to wait for).
func (c *FreezeController) Close() {
	if c == nil {
		return
	}
	c.life.Lock()
	if c.closed {
		c.life.Unlock()
		return
	}
	c.closed = true
	close(c.stop)
	started := c.started
	c.life.Unlock()
	if started {
		<-c.done
	}
}

// sourceText names what currently asserts the freeze.
func (c *FreezeController) sourceText() string {
	file := c.hook.FreezeFile()
	if file != "" && hooks.FreezeFileAsserted(file) {
		return "freeze file " + file
	}
	return "signal"
}

// check compares the current state with the last one and handles a
// transition. reason is the trigger ("" for the poller: the file);
// unfreezeReq marks an explicit unfreeze (SIGUSR2) so a refusal can be
// reported. The recorded reason always names what actually changed the
// state: a trigger that points the other way (a SIGUSR2 arriving after the
// file appeared but before the poll saw it) never becomes the reason of a
// freeze (review L-1).
func (c *FreezeController) check(ctx context.Context, reason string, unfreezeReq bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.hook.Frozen()
	if now && unfreezeReq {
		detail := fmt.Sprintf("Reason: %s cleared the signal freeze (if any), but %s still asserts the freeze: "+
			"the vault stays frozen until it is removed", reason, c.sourceText())
		c.logf("WARNING: %s", handlers.LogSafe(detail))
		c.record(ctx, EventUnfreezeRefused, detail)
	}
	if now != c.last {
		c.last = now
		triggerFreezes := reason != "" && !unfreezeReq
		triggerUnfreezes := reason != "" && unfreezeReq
		switch {
		case now && !triggerFreezes:
			reason = "freeze file created (" + c.hook.FreezeFile() + ")"
		case !now && !triggerUnfreezes:
			reason = "freeze file removed (" + c.hook.FreezeFile() + ")"
		}
		c.transition(ctx, now, reason)
		return
	}
	if now {
		// Still frozen: deny anything that slipped into the queue.
		c.denyPending()
	}
}

func (c *FreezeController) transition(ctx context.Context, frozen bool, reason string) {
	if frozen {
		// Deny first: the audit write may be slow.
		n := c.denyPending()
		detail := fmt.Sprintf("Reason: %s, pending approvals denied: %d", reason, n)
		c.logf("WARNING: VAULT FROZEN: %s. Every vault operation is refused until the freeze is lifted", handlers.LogSafe(detail))
		c.record(ctx, EventVaultFrozen, detail)
		return
	}
	detail := "Reason: " + reason
	c.logf("WARNING: vault unfrozen: %s", handlers.LogSafe(detail))
	c.record(ctx, EventVaultUnfrozen, detail)
}

// record writes the audit row and sends the security event. The freeze
// itself never depends on either succeeding.
func (c *FreezeController) record(ctx context.Context, event, detail string) {
	if err := c.vault.Audit(ctx, event, sql.NullString{}, detail, sql.NullString{}); err != nil {
		c.logf("WARNING: could not audit %s: %v", event, handlers.LogSafe(err.Error()))
	}
	c.notifier.Notify(ctx, approval.Event{Kind: approval.EventKind(event), Detail: detail, Time: time.Now()})
}

// denyPending denies every request waiting for approval and returns how
// many it denied.
func (c *FreezeController) denyPending() int {
	if c.broker == nil {
		return 0
	}
	n := 0
	for _, r := range c.broker.List() {
		if c.broker.Deny(r.RequestID, FrozenReason, "system") == nil {
			n++
		}
	}
	return n
}

// frozenGate wraps the vault's approval gate: a request is denied without
// reaching the operator while frozen, and an approval that lands while the
// vault froze is overridden.
type frozenGate struct {
	inner  approval.Gate
	frozen func() bool
}

func (g frozenGate) Consult(ctx context.Context, req approval.Request) approval.Decision {
	if g.frozen() {
		return approval.Decision{Allowed: false, Reason: FrozenReason, DecidedBy: "system"}
	}
	d := g.inner.Consult(ctx, req)
	if d.Allowed && g.frozen() {
		return approval.Decision{Allowed: false, Reason: FrozenReason, DecidedBy: "system"}
	}
	return d
}

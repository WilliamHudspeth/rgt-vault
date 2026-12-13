package vault

// Honey capabilities (RGT-30): decoy capability names that are never
// granted. ExecuteCapability records every attempt on one as a
// HONEY_CAPABILITY_TRIGGERED audit row and raises an alert through the
// detector, then carries on down the ordinary path, so the caller gets
// exactly the answer any other unregistered capability would give: there is
// no response that tells a prober it hit a trap. The detector itself lives
// in internal/honeycap.

import (
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Honey audit flood limits (RGT-30 review MED-1). Within one window an agent
// gets a HONEY_CAPABILITY_TRIGGERED row for each of its first
// HoneyAuditPerAgent probes; after that only for the probes whose running
// count is a power of two (64, 128, 256, ...). Every row carries
// "probes_in_window", so the log still says how many probes there were
// while a flood adds only O(log n) rows. On top of that budget (RGT-520) the
// FIRST probe of each (agent, honey name) in a window always gets a row, so
// a flood of one trap cannot hide a first probe of another. The alert side
// has its own de-duplication (internal/honeycap).
const (
	HoneyAuditPerAgent = 32
	HoneyAuditWindow   = time.Minute
	// honeyMaxAgents bounds the limiter; past it, agents share one of
	// honeyOverflowBuckets buckets chosen by a hash of the agent id.
	honeyMaxAgents       = 4096
	honeyOverflowBuckets = 64
	// HoneyNameClip is how many bytes of a probed name reach an audit row
	// or an alert; the rest is replaced by a "(+N bytes)" marker.
	HoneyNameClip = 128
)

// ClipHoneyName cuts s to at most HoneyNameClip bytes on a rune boundary
// and appends "(+N bytes)" naming what was cut.
func ClipHoneyName(s string) string {
	if len(s) <= HoneyNameClip {
		return s
	}
	cut := HoneyNameClip
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "(+" + strconv.Itoa(len(s)-cut) + " bytes)"
}

type honeyWindow struct {
	start time.Time
	n     uint64
}

// honeyLimiter decides which probes get an audit row.
type honeyLimiter struct {
	mu    sync.Mutex
	now   func() time.Time
	m     map[string]*honeyWindow
	names map[string]time.Time // (agent, honey name) -> start of its window
}

func newHoneyLimiter() *honeyLimiter {
	return &honeyLimiter{now: time.Now, m: map[string]*honeyWindow{}, names: map[string]time.Time{}}
}

// HoneyOverflowKey is the shared bucket an agent falls into when a honey
// table is full: one of honeyOverflowBuckets, chosen by a hash of the agent
// id, so that new agents do not all compete for one first-probe row and
// alert (RGT-520). It cannot be an agent id (agent ids are validated text).
func HoneyOverflowKey(agent string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(agent))
	return honeyOverflowKey + strconv.Itoa(int(h.Sum32()%honeyOverflowBuckets))
}

// admit counts a probe of the honey capability name (its configured
// spelling, so bounded by the configuration) by agent and reports the
// running count in the window and whether to write a row for it. A row is
// written for the first probe of each (agent, name) in a window, whatever
// the agent's budget says.
func (l *honeyLimiter) admit(agent, name string) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	key, nameKey := agent, agent+"\x00"+name
	if _, known := l.m[agent]; !known && len(l.m) >= honeyMaxAgents {
		for k, old := range l.m {
			if now.Sub(old.start) >= HoneyAuditWindow {
				delete(l.m, k)
			}
		}
		if len(l.m) >= honeyMaxAgents {
			key = HoneyOverflowKey(agent) // further agents share a bucket
		}
	}
	if _, known := l.names[nameKey]; !known && len(l.names) >= honeyMaxAgents {
		for k, start := range l.names {
			if now.Sub(start) >= HoneyAuditWindow {
				delete(l.names, k)
			}
		}
		if len(l.names) >= honeyMaxAgents {
			nameKey = HoneyOverflowKey(agent) + "\x00" + name
		}
	}
	w := l.m[key]
	if w == nil || now.Sub(w.start) >= HoneyAuditWindow {
		w = &honeyWindow{start: now}
		l.m[key] = w
	}
	w.n++
	first := false
	if start, known := l.names[nameKey]; !known || now.Sub(start) >= HoneyAuditWindow {
		l.names[nameKey] = now
		first = true
	}
	return w.n, first || w.n <= HoneyAuditPerAgent || w.n&(w.n-1) == 0
}

// honeyOverflowKey is the prefix of the overflow buckets.
const honeyOverflowKey = "\x00overflow"

// HoneyCapabilityEvent is the audit action of a honey-capability probe.
// It is a new, additive event name; no existing row format changes.
const HoneyCapabilityEvent = "HONEY_CAPABILITY_TRIGGERED"

// HoneyProbe describes one attempt on a honey capability. It never carries
// the presented token or the payload values (they may hold secrets).
type HoneyProbe struct {
	// Agent is the calling agent id as the server resolved it.
	Agent string
	// Capability is the requested name exactly as sent.
	Capability string
	// Version is the requested capability_version.
	Version int
	// Source names the entry point ("capability.execute").
	Source string
	// TokenPresented reports whether a non-empty token came with the call.
	TokenPresented bool
	// PayloadKeys is the number of top-level payload keys (not the values).
	PayloadKeys int
	// Matched is the configured honey name that Capability matched (set by
	// the vault, RGT-520): the requested name can be padded, cased or clipped
	// beyond recognition, this says which trap fired.
	Matched string
}

// HoneyDetector decides which capability names are traps and raises the
// alert for a probe. internal/honeycap.Set implements it.
type HoneyDetector interface {
	// IsHoney reports whether name is a honey capability.
	IsHoney(name string) bool
	// Names lists the configured honey names (used to refuse a registry
	// that registers one of them).
	Names() []string
	// Tripped raises the alert. It must not block for long or panic.
	Tripped(ctx context.Context, p HoneyProbe)
}

// HoneyMatcher is an optional extra of a HoneyDetector: it names the
// configured honey name a requested name matched (internal/honeycap.Set
// implements it). Without it the normalised requested name is recorded.
type HoneyMatcher interface {
	Match(name string) (configured string, ok bool)
}

// ReservingRegistry is a CapabilityRegistry that can atomically check its
// names against a matcher and refuse matching registrations from then on
// (internal/capabilities.Registry implements it).
type ReservingRegistry interface {
	ReserveNames(reserved func(name string) bool) error
}

// checkHoneyRegistry refuses a configuration in which a registered
// capability is a honey name under the detector's own matching (case and
// surrounding whitespace ignored): a trap that could be granted is not a
// trap, and a real capability shadowed by a trap would be silently
// disabled. A ReservingRegistry also refuses such names from then on.
// Another registry is checked by exact Lookup of the configured names.
func checkHoneyRegistry(h HoneyDetector, reg CapabilityRegistry) error {
	if h == nil || reg == nil {
		return nil
	}
	if rr, ok := reg.(ReservingRegistry); ok {
		if err := rr.ReserveNames(h.IsHoney); err != nil {
			return fmt.Errorf("vault: %w", err)
		}
		return nil
	}
	for _, n := range h.Names() {
		if spec, err := reg.Lookup(n); err == nil && spec != nil {
			return fmt.Errorf("vault: registered capability %q matches a honey capability name; rename one of them", n)
		}
	}
	return nil
}

// honeyProbe records and alerts on a probe of a honey capability. It reports
// whether name is a honey capability. A failed audit write does not change
// the caller's answer (that would be an oracle); the alert still fires.
func (v *Vault) honeyProbe(ctx context.Context, p HoneyProbe) bool {
	if v.honey == nil {
		return false
	}
	if m, ok := v.honey.(HoneyMatcher); ok {
		var hit bool
		if p.Matched, hit = m.Match(p.Capability); !hit {
			return false
		}
	} else {
		if !v.honey.IsHoney(p.Capability) {
			return false
		}
		p.Matched = strings.ToLower(strings.TrimSpace(p.Capability))
	}
	count, write := v.honeyLimit.admit(p.Agent, p.Matched)
	if write {
		v.writeHoneyRow(ctx, p, count)
	}
	v.honey.Tripped(ctx, p)
	return true
}

func (v *Vault) writeHoneyRow(ctx context.Context, p HoneyProbe, count uint64) {
	details := pyDumps(pyObject{
		{"agent", ClipHoneyName(p.Agent)},
		{"capability", ClipHoneyName(p.Capability)},
		{"honey_name", ClipHoneyName(p.Matched)},
		{"capability_version", p.Version},
		{"severity", "critical"},
		{"source", p.Source},
		{"token_presented", p.TokenPresented},
		{"payload_keys", p.PayloadKeys},
		{"probes_in_window", int(count)},
	})
	_ = v.withR(func() error {
		return v.logAudit(ctx, HoneyCapabilityEvent, sql.NullString{}, details)
	})
}

package captoken

import (
	"sync"
	"time"
)

// replayAlertEvery rate-limits observer events of one kind and agent: a
// flooder cannot turn the alarm into a flood of its own.
const replayAlertEvery = 60 * time.Second

// maxAlertsPerKindPerWindow caps the events of one kind in one window whatever
// their agents are: in legacy shared-token mode an agent id is self-asserted,
// so "once per agent" alone would let a client raise one event per made-up id.
const maxAlertsPerKindPerWindow = 8

// ReplayAlerts decides whether an alarm about the replay cache may be raised
// now (RGT-510). It keeps one event per kind and agent per minute and at most
// maxAlertsPerKindPerWindow per kind per minute, and drops keys whose minute
// has passed, so its table holds at most a few times that many keys however
// many agent ids a client invents. The cache occupancy alarm and the "cache
// full" alarm are keyed by kind alone. Safe for concurrent use.
type ReplayAlerts struct {
	now func() time.Time

	mu      sync.Mutex
	last    map[string]int64 // key -> unix seconds of the last event
	windows map[ReplayEventKind]*alertWindow
}

type alertWindow struct {
	start int64
	n     int
}

// NewReplayAlerts returns a limiter reading now (nil: time.Now).
func NewReplayAlerts(now func() time.Time) *ReplayAlerts {
	if now == nil {
		now = time.Now
	}
	return &ReplayAlerts{now: now, last: map[string]int64{}, windows: map[ReplayEventKind]*alertWindow{}}
}

// Allow reports whether an event of this kind about this agent may be raised
// now, and records it if so.
func (a *ReplayAlerts) Allow(kind ReplayEventKind, agent string) bool {
	now := a.now().Unix()
	window := int64(replayAlertEvery / time.Second)
	key := kind.String()
	if kind == ReplayAgentQuota {
		key += "/" + agent
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if last, ok := a.last[key]; ok && now-last < window {
		return false
	}
	w := a.windows[kind]
	if w == nil || now-w.start >= window {
		w = &alertWindow{start: now}
		a.windows[kind] = w
	}
	if w.n >= maxAlertsPerKindPerWindow {
		return false
	}
	// Drop the keys whose minute has passed, then bound the table.
	for k, t := range a.last {
		if now-t >= window {
			delete(a.last, k)
		}
	}
	a.last[key] = now
	w.n++
	return true
}

// Len is the number of rate-limit keys held (tests).
func (a *ReplayAlerts) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.last)
}

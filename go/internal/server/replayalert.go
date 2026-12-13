package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
)

// maxReplayAlertsInFlight bounds the goroutines delivering replay alarms: a
// slow webhook must not stall token verification, nor pile up goroutines. The
// cache itself already rate-limits the alarms (ReplayAlerts), so a dropped one
// is only logged.
const maxReplayAlertsInFlight = 4

// replayAlerter turns the capability replay cache's quota and occupancy alarms
// (RGT-510) into security events for the configured notifier (nil logs a
// warning line, like the other events). Delivery is asynchronous and bounded:
// the observer returns at once, so a slow notifier never delays a capability
// call. The cache rate-limits the alarms; the detail carries counts and the
// agent id, never a token.
func replayAlerter(n approval.Notifier) captoken.ReplayObserver {
	if n == nil {
		n = approval.LogNotifier{}
	}
	sem := make(chan struct{}, maxReplayAlertsInFlight)
	return func(e captoken.ReplayEvent) {
		select {
		case sem <- struct{}{}:
		default:
			logging.For("server").Warn("replay cache alarm dropped: the notifier is busy", slog.String(logging.FieldEvent, e.Kind.String()))
			return
		}
		ev := approval.Event{
			Kind:  approval.EventReplayPressure,
			Agent: e.Agent,
			Detail: fmt.Sprintf("replay cache %s: agent_live=%d agent_quota=%d live=%d max=%d",
				e.Kind, e.AgentLive, e.AgentQuota, e.Live, e.Max),
			Time: time.Now(),
		}
		go func() {
			defer func() { <-sem }()
			n.Notify(context.Background(), ev)
		}()
	}
}

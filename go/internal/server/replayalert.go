package server

import (
	"context"
	"fmt"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
)

// replayAlerter turns the capability replay cache's quota and occupancy alarms
// (RGT-510) into security events for the configured notifier (nil logs a
// warning line, like the other events). The cache rate-limits them, so a
// flooder cannot flood the alert channel; the detail carries counts and the
// agent id, never a token.
func replayAlerter(n approval.Notifier) captoken.ReplayObserver {
	if n == nil {
		n = approval.LogNotifier{}
	}
	return func(e captoken.ReplayEvent) {
		n.Notify(context.Background(), approval.Event{
			Kind:  approval.EventReplayPressure,
			Agent: e.Agent,
			Detail: fmt.Sprintf("replay cache %s: agent_live=%d agent_quota=%d live=%d max=%d",
				e.Kind, e.AgentLive, e.AgentQuota, e.Live, e.Max),
			Time: time.Now(),
		})
	}
}

package tui

import (
	"strings"
	"testing"
)

// RGT-527: the audit stream does not filter by action, so the new
// ACTION_EXECUTED row (agent in the principal column) is shown as is.
func TestAuditViewShowsActionExecuted(t *testing.T) {
	m := New(&fakeClient{}, "default")
	m.loaded, m.mode = true, modeAudit
	m.auditEntries = []AuditEntry{
		{Timestamp: "2026-11-29T12:00:07+00:00", Event: "ACTION_EXECUTED", Principal: "coder",
			Detail: "namespace=github agent=coder action=http_get_with_auth destination=api.github.com:443 status=2xx"},
	}
	out := m.View()
	for _, want := range []string{"12:00:07", "ACTION_EXECUTED", "coder", "api.github.com:443 2xx http_get"} {
		if !strings.Contains(out, want) {
			t.Errorf("audit view lacks %q:\n%s", want, out)
		}
	}
}

func TestAuditDetailTextFallbacks(t *testing.T) {
	for _, e := range []AuditEntry{
		{Event: "LEASE_GRANTED", Detail: "action=x destination=y status=z"}, // not an executed row
		{Event: "ACTION_EXECUTED", Detail: "garbage"},
		{Event: "ACTION_EXECUTED", Detail: "namespace=a action=b"},
	} {
		if got := auditDetailText(e); got != e.Detail {
			t.Errorf("%+v -> %q", e, got)
		}
	}
}

func TestAuditDetailTextExecuted(t *testing.T) {
	e := AuditEntry{Event: "ACTION_EXECUTED",
		Detail: "namespace=github agent=coder action=http_get_with_auth destination=api.github.com:443 status=2xx"}
	if got := auditDetailText(e); got != "api.github.com:443 2xx http_get_with_auth" {
		t.Fatalf("got %q", got)
	}
}

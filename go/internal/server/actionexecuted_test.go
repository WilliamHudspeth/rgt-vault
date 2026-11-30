package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// RGT-527 end-to-end: a use writes exactly one ACTION_EXECUTED row (action,
// host:port, status class, agent in agent_id) and the row holds no secret,
// path or query. Fails if the OnExecuted wiring in stack.go is dropped.

func rowsOf(d *destStackEnv, action string) []map[string]any {
	var out []map[string]any
	for _, r := range d.auditRows("") {
		if r["action"] == action {
			out = append(out, r)
		}
	}
	return out
}

func TestStackActionExecutedRow(t *testing.T) {
	d := newDestStackEnv(t, actions.DestinationsEnforce)
	const secret = "tok_known_secret_value_0123456789"
	d.set("github", "GITHUB_TOKEN", secret, nil)

	code, m := d.use("coder", "github", "GITHUB_TOKEN", d.aURL("/private/path/segment?api_key=queryvalue"))
	if code != http.StatusOK {
		t.Fatalf("use: %d %v", code, m)
	}
	rows := rowsOf(d, vault.ActionExecutedEvent)
	if len(rows) != 1 {
		t.Fatalf("ACTION_EXECUTED rows = %d, want 1", len(rows))
	}
	row := rows[0]
	want := "namespace=github agent=coder action=http_get_with_auth destination=a.test:" + d.aPort + " status=2xx"
	if row["details"] != want || row["agent_id"] != "coder" || row["secret_name"] != "GITHUB_TOKEN" {
		t.Fatalf("row = %v, want details %q", row, want)
	}
	for _, bad := range []string{secret, "private", "segment", "api_key", "queryvalue", "Bearer", "Authorization"} {
		for k, v := range row {
			if s, ok := v.(string); ok && strings.Contains(s, bad) {
				t.Errorf("ACTION_EXECUTED row field %s leaks %q: %q", k, bad, s)
			}
		}
	}
	if got := strings.Join(d.recentActions(3), ","); got != "LEASE_GRANTED,ACTION_EXECUTED,LEASE_RETURNED" {
		t.Fatalf("audit order = %s", got)
	}

	// An upstream 3xx (redirects are not followed): the action fails, the
	// request was still sent, so one more row with the 3xx class.
	if code, _ := d.use("coder", "github", "GITHUB_TOKEN", d.aURL("/r-off")); code == http.StatusOK {
		t.Fatal("redirect followed")
	}
	rows = rowsOf(d, vault.ActionExecutedEvent)
	if len(rows) != 2 || !strings.HasSuffix(rows[0]["details"].(string), "status=3xx") {
		t.Fatalf("rows after redirect = %v", rows)
	}

	// A refused destination: DESTINATION_REFUSED, and no new ACTION_EXECUTED.
	code, _ = d.use("coder", "github", "GITHUB_TOKEN", d.bURL("/collect"))
	if code != http.StatusForbidden {
		t.Fatalf("refusal: %d", code)
	}
	if n := len(rowsOf(d, vault.ActionExecutedEvent)); n != 2 {
		t.Fatalf("ACTION_EXECUTED rows after refusal = %d, want 2", n)
	}
	if n := len(rowsOf(d, vault.DestinationRefusedEvent)); n != 1 {
		t.Fatalf("DESTINATION_REFUSED rows = %d, want 1", n)
	}
	d.assertBUntouched()
	if m := d.mustOK("POST", "/v1/audit/verify", nil); m["ok"] != true {
		t.Fatal("audit chain does not verify")
	}
}

// The agent_id column is not hashed, so the agent is also in the hashed
// details: forging either breaks the chain or is visible next to the other.
func TestStackActionExecutedAgentIsHashed(t *testing.T) {
	d := newDestStackEnv(t, actions.DestinationsEnforce)
	if code, m := d.use("coder", "github", "GITHUB_TOKEN", d.aURL("/ok")); code != http.StatusOK {
		t.Fatalf("use: %d %v", code, m)
	}
	row := d.lastRow(vault.ActionExecutedEvent)
	if !strings.Contains(row["details"].(string), " agent=coder ") {
		t.Fatalf("details lack the agent: %v", row["details"])
	}
	db := d.rawDB()
	// Forging the hashed details is caught.
	if _, err := db.Exec(`UPDATE audit_logs SET details = REPLACE(details, 'agent=coder', 'agent=innocent') WHERE action = 'ACTION_EXECUTED'`); err != nil {
		t.Fatal(err)
	}
	if m := d.mustOK("POST", "/v1/audit/verify", nil); m["ok"] != false {
		t.Fatalf("forged agent in details verifies: %v", m)
	}
}

// RGT-527: when the audit write fails after the request was sent, the result
// is withheld with a stable, non-generic class and a "do not retry" text, on
// both the use endpoint and the capability path.
func TestStackActionExecutedAuditFailureClass(t *testing.T) {
	d := newDestStackEnv(t, actions.DestinationsEnforce, func(c *actions.Config) {
		c.OnExecuted = func(context.Context, actions.Executed) error { return errors.New("disk full") }
	})
	code, m := d.use("coder", "github", "GITHUB_TOKEN", d.aURL("/ok"))
	detail, _ := m["detail"].(string)
	if code != http.StatusInternalServerError || m["error"] != "AuditFailureAfterSendError" ||
		!strings.Contains(detail, "WAS sent") || !strings.Contains(detail, "Do NOT retry") || strings.Contains(detail, "disk full") {
		t.Fatalf("use: %d %v", code, m)
	}
	code, m = d.agent("POST", "/v1/capabilities/execute", map[string]any{
		"capability": "secrets.use", "capability_token": d.sign("coder", "secrets.use", 1), "agent_id": "coder",
		"payload": map[string]any{"secret_name": "GITHUB_TOKEN", "namespace": "github", "action": "http_get_with_auth",
			"params": map[string]any{"url": d.aURL("/ok")}},
	})
	if code != http.StatusInternalServerError || m["error"] != "AuditFailureAfterSendError" {
		t.Fatalf("capability: %d %v", code, m)
	}
}

// The capability path (secrets.use) goes through the same registry.
func TestStackActionExecutedCapabilityPath(t *testing.T) {
	d := newDestStackEnv(t, actions.DestinationsEnforce)
	code, m := d.agent("POST", "/v1/capabilities/execute", map[string]any{
		"capability": "secrets.use", "capability_token": d.sign("coder", "secrets.use", 1), "agent_id": "coder",
		"payload": map[string]any{"secret_name": "GITHUB_TOKEN", "namespace": "github", "action": "http_get_with_auth",
			"params": map[string]any{"url": d.aURL("/ok")}},
	})
	if code != http.StatusOK {
		t.Fatalf("capability use: %d %v", code, m)
	}
	rows := rowsOf(d, vault.ActionExecutedEvent)
	if len(rows) != 1 || rows[0]["agent_id"] != "coder" ||
		rows[0]["details"] != "namespace=github agent=coder action=http_get_with_auth destination=a.test:"+d.aPort+" status=2xx" {
		t.Fatalf("rows = %v", rows)
	}
}

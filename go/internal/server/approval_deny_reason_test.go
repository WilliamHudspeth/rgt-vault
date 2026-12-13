package server

// RGT-513 (PR #60 review): an operator's denial reason may span lines, and it
// is stored in the APPROVAL_DENIED audit row. The row must hold CR, LF and TAB
// as the two-character escapes (audit.Sanitize), so that a reason cannot forge
// a second log line; TestDenyReasonAllowsLineBreaksOnly only covers the
// request validation.

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/audit"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
)

const denyReason = "too broad\r\nAPPROVAL_APPROVED forged\tline"

// denyParked waits for the one parked request, denies it with denyReason
// and returns once the requester's call has returned.
func (e *testEnv) denyParked(t *testing.T, start func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); start() }()
	deadline := time.Now().Add(3 * time.Second)
	var id string
	for time.Now().Before(deadline) && id == "" {
		_, m, _ := e.call("GET", "/v1/requests", e.opTok, nil)
		if list, _ := m["requests"].([]any); len(list) > 0 {
			id = fmt.Sprint(list[0].(map[string]any)["request_id"])
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("the request was never parked")
	}
	code, m, _ := e.call("POST", "/v1/requests/"+id+"/deny", e.opTok, map[string]any{"reason": denyReason})
	if code != http.StatusOK {
		t.Fatalf("deny: %d %v", code, m)
	}
	<-done
}

func (e *testEnv) deniedRowDetails(t *testing.T) []string {
	t.Helper()
	rows, err := e.rawDB().Query(`SELECT details FROM audit_logs WHERE action = 'APPROVAL_DENIED'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func checkDeniedRow(t *testing.T, where string, details []string) {
	t.Helper()
	if len(details) != 1 {
		t.Fatalf("%s: %d APPROVAL_DENIED rows, want 1: %q", where, len(details), details)
	}
	d := details[0]
	if strings.ContainsAny(d, "\r\n\t") {
		t.Errorf("%s: the row holds a raw CR, LF or TAB: %q", where, d)
	}
	want := audit.Sanitize(denyReason)
	if want != `too broad\r\nAPPROVAL_APPROVED forged\tline` {
		t.Fatalf("Sanitize = %q", want)
	}
	if !strings.HasSuffix(d, "Reason: "+want) {
		t.Errorf("%s: row %q does not end with the escaped reason %q", where, d, want)
	}
}

// The read path: the vault writes the row.
func TestDenyReasonIsEscapedInTheAuditRowOfARead(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5})
	e.denyParked(t, func() {
		e.call("POST", "/v1/secrets/open/k/lease", e.agentTok, map[string]any{"agent": "bot", "purpose": "p"})
	})
	checkDeniedRow(t, "read", e.deniedRowDetails(t))
}

// A gated set / rotate / revoke: the handler writes the row.
func TestDenyReasonIsEscapedInTheAuditRowOfAGatedOp(t *testing.T) {
	e := newEnv(t, envOpts{policy: honeyPolicy, approval: true, operator: true, approvalTTL: 5})
	h, err := New(Config{
		Vault: e.stack.Vault, AgentTokens: auth.NewTokenStore(filepath.Join(e.dir, "agent.token")),
		OperatorTokens:         auth.NewTokenStore(filepath.Join(e.dir, "operator.token")),
		LegacyPrivilegedRoutes: true, Broker: e.stack.Broker, Actions: e.stack.Actions,
		Capabilities: e.stack.Capabilities, GatedOps: []approval.GatedOp{approval.OpSet},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	e.denyParked(t, func() {
		e.call("POST", "/v1/secrets", e.agentTok,
			map[string]any{"name": "k", "value": "x", "namespace": "open", "agent": "bot", "purpose": "p"})
	})
	checkDeniedRow(t, "set", e.deniedRowDetails(t))
}

package mcp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// RGT-527: when the server sent an HTTP action but could not write its audit
// row, it answers 500 with the class AuditFailureAfterSendError and a text
// that says the request WAS sent and must NOT be retried. Both tools that can
// run an action must hand that text to the model (an ordinary 500 would read
// as a transient failure worth retrying, and a POST would be sent twice). The
// body below is what the real server sends (server/actionexecuted_test.go).
const auditFailureBody = `{"error":"AuditFailureAfterSendError","detail":"Action 'http_get_with_auth': the request WAS sent, and its result is withheld because the audit write failed. Do NOT retry: a retry sends the request again. Ask the operator to check the audit log.","incident_id":"5e4029e0262bb113"}`

func TestAuditFailureAfterSendReachesTheModel(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, auditFailureBody)
	}))
	defer ts.Close()
	cases := []struct {
		tool string
		args map[string]any
	}{
		{"execute_secret", map[string]any{"namespace": "ns", "name": "k", "action": "http_get_with_auth", "params": map[string]any{"url": "https://a.example/x"}}},
		{"execute_capability", map[string]any{"capability": "secrets.use", "capability_token": testCapToken,
			"payload": map[string]any{"secret_name": "k", "namespace": "ns", "action": "http_get_with_auth"}}},
	}
	for _, c := range cases {
		t.Run(c.tool, func(t *testing.T) {
			text, isErr := newTestServer(ts).callTool(c.tool, c.args)
			if !isErr {
				t.Fatalf("not an error: %q", text)
			}
			for _, want := range []string{"AuditFailureAfterSendError", "the request WAS sent", "Do NOT retry", "HTTP 500", "incident 5e4029e0262bb113"} {
				if !strings.Contains(text, want) {
					t.Errorf("%s: %q lacks %q", c.tool, text, want)
				}
			}
			if strings.Contains(text, "backend error: 500") || strings.Contains(text, "execution_failed") {
				t.Errorf("%s: generic text %q", c.tool, text)
			}
		})
	}
}

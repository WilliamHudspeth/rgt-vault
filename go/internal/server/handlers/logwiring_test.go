package handlers

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging/logtest"
)

// An unexpected handler error is logged for the operator (under the incident
// id) but credentials inside its text, and request-derived values, never reach
// the log unscrubbed or unencoded.
func TestWriteErrorLogRedactsCredentials(t *testing.T) {
	var buf strings.Builder
	logtest.Install(t, &buf)
	req := httptest.NewRequest("GET", "/v1/x", nil)
	req.URL.Path = "/v1/probe/secret=tok_PLANTED_0001\nERROR forged"
	err := errors.New("upstream said: Authorization: Bearer tok_PLANTED_0001; master_key=mk_PLANTED_0002 totp_code=135790\nlevel=ERROR msg=pwned")
	rec := httptest.NewRecorder()
	writeError(rec, req, err)
	WriteAppError(rec, req, 403, "Forbidden", "denied")

	out := buf.String()
	for _, p := range []string{"tok_PLANTED_0001", "mk_PLANTED_0002", "135790"} {
		if strings.Contains(out, p) || strings.Contains(rec.Body.String(), p) {
			t.Errorf("leaks %q:\n%s", p, out)
		}
	}
	if !strings.Contains(out, "unexpected handler error") || !strings.Contains(out, "incident_id=") {
		t.Errorf("error not logged under an incident id:\n%s", out)
	}
	if n := strings.Count(out, "\n"); n != 2 || strings.Contains(out, "\nERROR forged") || strings.Contains(out, "\nlevel=ERROR") {
		t.Errorf("log lines forged (%d lines):\n%s", n, out)
	}
}

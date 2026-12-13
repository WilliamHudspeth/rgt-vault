package handlers

import (
	"errors"
	"fmt"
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

// The "[TRUNCATED n]" marker of a cut path survives LogSafe's own cap, with the
// right count (RGT-512 review L-e).
func TestLogPathKeepsTheTruncationMarker(t *testing.T) {
	path := "/v1/" + strings.Repeat("a:pw/", 3000)
	got := LogPath(path)
	var n int
	if i := strings.LastIndex(got, "[TRUNCATED "); i < 0 || !strings.HasSuffix(got, "]") {
		t.Fatalf("marker lost: %q", got)
	} else if _, err := fmt.Sscanf(got[i:], "[TRUNCATED %d]", &n); err != nil {
		t.Fatalf("marker unreadable: %q", got[i:])
	}
	kept := len(got) - len(fmt.Sprintf("[TRUNCATED %d]", n))
	if kept+n != len(path) || len(got) > 256 {
		t.Errorf("kept %d + dropped %d != %d, or %d bytes > 256", kept, n, len(path), len(got))
	}
}

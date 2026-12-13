package gateway

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging/logtest"
)

// The admin audit lines name the caller and the request but never a credential:
// a bad operator token, the query string and request-derived text are scrubbed
// and encoded by the hardened logger.
func TestGatewayAdminLogsAreScrubbed(t *testing.T) {
	py := newBackend(t, "PY")
	defer py.Close()
	gw := makeGateway(t, py.URL, py.URL, 0)
	var buf bytes.Buffer
	logtest.Install(t, &buf)

	// Unauthenticated, with credentials in the path, query and remote address.
	req := httptest.NewRequest(http.MethodGet, "/__cutover/secret=tok_PLANTED_0001/totp_code=135790?go=master_key=mk_PLANTED_0002&token=tok_PLANTED_0001", nil)
	req.Header.Set("Authorization", "Bearer tok_PLANTED_0003")
	req.RemoteAddr = "127.0.0.1:1\nlevel=ERROR msg=forged password=hunter2-planted"
	gw.ServeHTTP(httptest.NewRecorder(), req)
	// Authenticated: the go= value is logged and must be scrubbed.
	req = httptest.NewRequest(http.MethodGet, "/__cutover/stats?go=master_key%3Dmk_PLANTED_0002", nil)
	req.Header.Set("Authorization", "Bearer "+testOperatorToken)
	gw.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	for _, p := range []string{"tok_PLANTED_0001", "tok_PLANTED_0003", "mk_PLANTED_0002", "135790", "hunter2-planted", testOperatorToken} {
		if strings.Contains(out, p) {
			t.Errorf("leaks %q:\n%s", p, out)
		}
	}
	if n := strings.Count(out, "\n"); n != 2 || strings.Contains(out, "\nlevel=ERROR") {
		t.Errorf("want two single-line records, got %d:\n%s", n, out)
	}
}

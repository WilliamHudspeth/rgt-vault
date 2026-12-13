package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging/logtest"
)

// Throw-away values. None may reach the log (RGT-512).
const (
	plantTok  = "tok_PLANTED_0001"
	plantTOTP = "135790"
	plantKey  = "mk_PLANTED_0002"
)

func noPlanted(t *testing.T, where, text string) {
	t.Helper()
	for _, p := range []string{plantTok, plantTOTP, plantKey} {
		if strings.Contains(text, p) {
			t.Errorf("%s leaks %q:\n%s", where, p, text)
		}
	}
}

// The access log carries method, path, status and duration only. A credential
// in the query, a header or the body is never logged, and one a client puts in
// the PATH is scrubbed by the Redactor on the way out.
func TestRequestLogRedactsCredentials(t *testing.T) {
	var buf bytes.Buffer
	logtest.Install(t, &buf)
	h, token := hardenedServer(t, nil)

	req := httptest.NewRequest("POST", "/v1/secrets?token="+plantTok+"&totp_code="+plantTOTP, strings.NewReader(`{"value":"`+plantTok+`"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Totp", plantTOTP)
	req.Header.Set("Cookie", "sid="+plantTok)
	h.ServeHTTP(httptest.NewRecorder(), req)
	// In the path: key=value, Bearer scheme.
	do(h, "GET", "/v1/probe/secret="+plantTok+"/totp_code="+plantTOTP+"/master_key="+plantKey, token, nil, "")
	do(h, "GET", "/v1/probe/Bearer%20"+plantTok, "", nil, "")
	// A bad bearer: 401, the presented value must not be logged.
	do(h, "GET", "/v1/secrets", plantTok, nil, "")

	out := buf.String()
	noPlanted(t, "request log", out)
	if !strings.Contains(out, "msg=http_request") || !strings.Contains(out, "http_status=401") || !strings.Contains(out, "http_path=") {
		t.Errorf("no structured access record:\n%s", out)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "time=") {
			t.Errorf("not one record per line: %q", line)
		}
	}
	if strings.Contains(out, "x-totp") || strings.Contains(out, "Authorization") || strings.Contains(out, "?token") {
		t.Errorf("a header or query string reached the log:\n%s", out)
	}
}

// The panic VALUE is never logged (it can embed request data), only its type
// and the stack, under the incident id the client was given; the path is
// scrubbed and encoded.
func TestRecoverMiddlewareLogsTypeNotValue(t *testing.T) {
	var buf bytes.Buffer
	logtest.Install(t, &buf)
	mw := &Middleware{}
	h := mw.RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom secret=" + plantTok + " totp_code=" + plantTOTP)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/boom/master_key="+plantKey+"/x%0AFORGED", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	out := buf.String()
	noPlanted(t, "panic log", out+rec.Body.String())
	if !strings.Contains(out, "panic in handler") || !strings.Contains(out, "panic_type=string") || !strings.Contains(out, "incident_id=") {
		t.Errorf("panic not logged with type and incident id:\n%s", out)
	}
	if strings.Count(out, "\ntime=") != 0 || strings.Contains(out, "\nFORGED") {
		t.Errorf("forged line:\n%s", out)
	}
}

// Race: many concurrent requests (access log, 401 limiter, panics) through one
// hardened logger.
func TestServerLoggingConcurrent(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	logtest.Install(t, lockedWriter{&mu, &buf})
	h, token := hardenedServer(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				tok := token
				if j%3 == 0 {
					tok = plantTok
				}
				do(h, "GET", "/v1/probe/secret="+plantTok, tok, nil, "")
				do(h, "GET", "/healthz", "", nil, "")
			}
		}(i)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	noPlanted(t, "concurrent log", buf.String())
	if strings.Count(buf.String(), "msg=http_request") < 12*20*2 {
		t.Errorf("records lost: %d", strings.Count(buf.String(), "msg=http_request"))
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

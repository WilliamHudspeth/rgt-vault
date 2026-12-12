package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAllowedWhileFrozen(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/healthz", true},
		{"GET", "/crossdomain.xml", true},
		{"GET", "/v1/audit", true},
		{"POST", "/v1/audit/verify", true},
		{"GET", "/v1/requests", true},
		{"POST", "/v1/requests/abc/deny", true},
		{"POST", "/v1/requests/abc/approve", false},
		{"POST", "/v1/requests//deny", false},
		{"POST", "/v1/requests/abc/deny/x", false},
		{"POST", "/v1/requests/deny", false},
		{"GET", "/v1/requests/abc/deny", false},
		{"POST", "/healthz", false},
		{"POST", "/v1/audit", false},
		{"GET", "/v1/audit/verify", false},
		{"POST", "/v1/secrets/ns/n/use", false},
		{"POST", "/v1/secrets/ns/n/lease", false},
		{"GET", "/v1/secrets", false},
		{"POST", "/v1/capabilities/execute", false},
		{"GET", "/v1/capabilities", false},
		{"GET", "/v1/actions", false},
		{"POST", "/v1/rotate", false},
		{"POST", "/v1/policy/simulate", false},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		if got := allowedWhileFrozen(r); got != c.want {
			t.Errorf("%s %s: %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

func TestFreezeGateAndFail(t *testing.T) {
	frozen := true
	h := &Handlers{Frozen: func() bool { return frozen }}
	reached := false
	gate := h.FreezeGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		h.fail(w, r, errors.New("some policy denial"))
	}))
	rec := httptest.NewRecorder()
	gate.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/secrets/a/b/use", nil))
	if reached || rec.Code != 503 || !strings.Contains(rec.Body.String(), `"error":"VaultFrozen"`) ||
		!strings.Contains(rec.Body.String(), `"detail":"the vault is frozen by the operator"`) {
		t.Fatalf("gate: reached=%v %d %s", reached, rec.Code, rec.Body)
	}
	// An allowed route passes the gate; fail reports the freeze.
	rec = httptest.NewRecorder()
	gate.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/audit", nil))
	if !reached || rec.Code != 503 {
		t.Fatalf("allowed route: reached=%v %d", reached, rec.Code)
	}
	// Not frozen: the request goes through and fail keeps the real error.
	frozen, reached = false, false
	rec = httptest.NewRecorder()
	gate.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/secrets/a/b/use", nil))
	if !reached || rec.Code != 500 {
		t.Fatalf("not frozen: reached=%v %d", reached, rec.Code)
	}
	// No kill switch configured.
	if (&Handlers{}).frozen() {
		t.Fatal("nil Frozen reports frozen")
	}
}

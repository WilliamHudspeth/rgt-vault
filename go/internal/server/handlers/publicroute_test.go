package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// RGT-513: AuditHTTP and the auth middleware classify a public route with ONE
// helper, on the path the router matches (RoutePath). A request that reaches
// AuditHTTP without a principal is let through only for exactly the routes the
// middleware lets through unauthenticated; everything else, including an
// encoded spelling the router would not match as /healthz, fails closed (401).
func TestAuditHTTPFailsClosedWithoutPrincipalLikeTheMiddleware(t *testing.T) {
	tests := []struct {
		method, target string
		public         bool
	}{
		{"GET", "/healthz", true},
		{"GET", "/crossdomain.xml", true},
		{"GET", "/clientaccesspolicy.xml", true},
		{"POST", "/healthz", false},
		{"GET", "/v1/secrets/ns/name", false},
		{"GET", "/v1/requests", false},
		// The decoded path is /healthz but the router (and the middleware) see
		// the encoded one: not a public route.
		{"GET", "/%68ealthz", false},
		{"GET", "/crossdomain%2Exml", false},
		{"GET", "/healthz/", false},
	}
	h := &Handlers{}
	for _, tc := range tests {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		reached := false
		rec := httptest.NewRecorder()
		h.AuditHTTP(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })).ServeHTTP(rec, req)
		if got := PublicRoute(req); got != tc.public {
			t.Errorf("%s %s: PublicRoute = %v, want %v", tc.method, tc.target, got, tc.public)
		}
		if reached != tc.public {
			t.Errorf("%s %s: AuditHTTP served it without a principal = %v, want %v (status %d)", tc.method, tc.target, reached, tc.public, rec.Code)
		}
		if !tc.public && rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: status %d, want 401", tc.method, tc.target, rec.Code)
		}
	}
}

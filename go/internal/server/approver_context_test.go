package server

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
)

// RGT-510: the operator's list shows who really asked (token id and agent from
// the authenticated identity) and how long is left, and an approval carries no
// parameters that could change what runs.
// Mutation check: removing the new fields from ListRequests fails the first
// block; allowing extra fields in the approve body fails the second.
func TestApproverContextAndBinding(t *testing.T) {
	e := newH2Env(t, nil)
	e.seed("prod", "plain", "SENTINEL", false)
	infos, err := e.store.List()
	if err != nil {
		t.Fatal(err)
	}
	aliceID := ""
	for _, i := range infos {
		if i.Agent == "alice" && len(i.Scopes) == 1 && i.Scopes[0] == "agent" {
			aliceID = i.ID
		}
	}
	if aliceID == "" {
		t.Fatalf("alice's agent token not found in %+v", infos)
	}

	before := time.Now()
	done := e.useAsync("prod", "plain")
	req := e.pending(1)[0]

	// Who, what, why, when.
	if req["requester_token_id"] != aliceID || req["requester_agent"] != "alice" || req["agent"] != "alice" {
		t.Fatalf("requester identity = %v / %v / %v, want token %s", req["requester_token_id"], req["requester_agent"], req["agent"], aliceID)
	}
	if req["namespace"] != "prod" || req["secret_name"] != "plain" || req["purpose"] != "p" || req["action"] == "" {
		t.Fatalf("request = %v", req)
	}
	in, ok := req["expires_in"].(float64)
	if !ok || in < 1 || in > 30 {
		t.Fatalf("expires_in = %v, want 1..30 (the approval timeout is 30 s)", req["expires_in"])
	}
	at, ok := req["expires_at"].(float64)
	if !ok || math.Abs(at-(float64(before.UnixNano())/1e9+30)) > 5 {
		t.Fatalf("expires_at = %v", req["expires_at"])
	}
	if _, leaked := req["token"]; leaked {
		t.Fatalf("the listing carries a token: %v", req)
	}

	// The approval names nothing but the id (and the code): a body that tries
	// to change the action, the secret or the destination is refused and the
	// request stays pending, unchanged.
	id := req["request_id"].(string)
	for _, body := range []map[string]any{
		{"namespace": "other", "secret_name": "x"},
		{"action": "rotate"},
		{"destination": "evil.example:443"},
	} {
		if c, _, _ := e.do("POST", "/v1/requests/"+id+"/approve", e.opA, body); c != 400 && c != 422 {
			t.Fatalf("approve with %v = %d, want a refusal", body, c)
		}
	}
	again := e.pending(1)[0]
	for _, k := range []string{"request_id", "agent", "namespace", "secret_name", "purpose", "action", "requester_token_id", "expires_at"} {
		if again[k] != req[k] {
			t.Fatalf("field %s changed while pending: %v -> %v", k, req[k], again[k])
		}
	}
	// A plain approve runs the stored request: alice leases exactly prod/plain.
	if c, m, _ := e.approve(e.opA, id, ""); c != 200 {
		t.Fatalf("approve: %d %v", c, m)
	}
	if res := <-done; res.code != 200 {
		t.Fatalf("approved use: %d %v", res.code, res.body)
	}
}

// RGT-510 review (LOW-2): when the TOTP verifier's state is unusable, an
// operator's CORRECT code is refused as "unavailable" (503), is not counted as
// a bad attempt (no auto-deny, no lockout, no bad-code event), and raises its
// own security event. Mutation check: mapping the state failure to an invalid
// code fails this test.
func TestVerifierStateFailureIsNotABadCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	var secretPath string
	e := newH2Env(t, func(so *StackOptions) {
		secretPath = so.TOTPSecretFile
		so.ApprovalUnavailableBackoff = 100 * time.Millisecond
	})
	e.seed("prod", "guarded", "SENTINEL", true)
	done := e.useAsync("prod", "guarded")
	id := e.pending(1)[0]["request_id"].(string)
	// Make the replay state untrusted after the server started.
	if err := os.Chmod(secretPath+".state", 0o644); err != nil {
		t.Fatal(err)
	}
	sawRetryAfter := false
	for i := 0; i < 15; i++ { // more than the request cap (5) and the operator cap (10)
		code, body, hdr := e.approve(e.opA, id, e.goodCode())
		if hdr.Get("Retry-After") != "" {
			sawRetryAfter = true // the verifier is being rested: the answer says when to retry
		}
		if code != 503 || body["error"] != "ApprovalVerifierUnavailable" && !strings.Contains(fmt.Sprint(body), "ApprovalVerifierUnavailable") {
			t.Fatalf("attempt %d: %d %v", i, code, body)
		}
	}
	if !sawRetryAfter {
		t.Fatal("no answer carried Retry-After while the verifier was being rested")
	}
	if n := e.notes.count(approval.EventVerifierUnavailable); n < 1 {
		t.Fatalf("no %s event: %v", approval.EventVerifierUnavailable, e.notes.kinds())
	}
	for _, k := range []approval.EventKind{approval.EventBadCode, approval.EventAutoDenied, approval.EventLockout, approval.EventThrottled} {
		if e.notes.count(k) != 0 {
			t.Fatalf("an unusable verifier raised %s", k)
		}
	}
	if len(e.pending(1)) != 1 {
		t.Fatal("the request did not stay pending")
	}
	// Repair the state: after the (short) backoff the same operator approves
	// (not locked out).
	if err := os.Chmod(secretPath+".state", 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if c, m, _ := e.approve(e.opA, id, e.goodCode()); c != 200 {
		t.Fatalf("approve after the repair: %d %v", c, m)
	}
	if res := <-done; res.code != 200 {
		t.Fatalf("use: %d %v", res.code, res.body)
	}
}

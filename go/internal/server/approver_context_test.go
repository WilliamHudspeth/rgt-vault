package server

import (
	"math"
	"testing"
	"time"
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

package actions

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
)

// RGT-537 review: a guard refusal AFTER a request went out (a redirect hop)
// is not "rejected before anything was sent". The caller must not be told to
// fix the request and retry a POST that already ran: it is a plain execution
// error, and the request that went out has its ACTION_EXECUTED record.
func TestRefusalAfterSendIsNotRejected(t *testing.T) {
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/to-private", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	srv, cfg := tlsServer(t, mux)
	cfg.MaxRedirects = 2
	sink := &execSink{}
	cfg.OnExecuted = sink.hook
	r := registry(t, cfg)
	for _, path := range []string{"/to-private", "/loop"} {
		hits.Store(0)
		sink.rows = nil
		_, err := r.Execute(useCtx(), "http_post_with_auth", []byte(testSecret), map[string]any{"url": srv.URL + path, "body": "x"})
		if err == nil || !errors.Is(err, ErrActionExecution) {
			t.Fatalf("%s: err = %v", path, err)
		}
		if hits.Load() == 0 || len(sink.rows) == 0 {
			t.Errorf("%s: %d upstream hits, %d ACTION_EXECUTED rows", path, hits.Load(), len(sink.rows))
		}
		if errors.Is(err, ErrActionRejected) {
			t.Errorf("%s: sent (%d hits) yet classified rejected: %v", path, hits.Load(), err)
		}
	}
}

// The other side: a refusal at the first dial sent nothing, so it is a
// rejection and no ACTION_EXECUTED record is written.
func TestRefusalBeforeSendIsRejected(t *testing.T) {
	sink := &execSink{}
	r := registry(t, Config{OnExecuted: sink.hook})
	_, err := r.Execute(useCtx(), "http_get_with_auth", []byte(testSecret), map[string]any{"url": "https://localhost:1/x"})
	if !errors.Is(err, ErrActionRejected) {
		t.Fatalf("err = %v", err)
	}
	if len(sink.rows) != 0 {
		t.Errorf("%d ACTION_EXECUTED rows for a request that was never sent", len(sink.rows))
	}
}

// The guard's own failures are server faults, not client errors.
func TestInternalGuardFailureIsFault(t *testing.T) {
	for _, reason := range []netguard.Reason{netguard.ReasonInternalErr, netguard.ReasonNetwork, netguard.ReasonDNS} {
		for _, sent := range []bool{false, true} {
			err := mapGuard(&netguard.BlockedError{Reason: reason, Detail: "x"}, sent)
			if err == nil || errors.Is(err, ErrActionRejected) {
				t.Errorf("%s (sent=%v): %v", reason, sent, err)
			}
		}
	}
	// And the address refusal flips with sent.
	be := &netguard.BlockedError{Reason: netguard.ReasonAddress, Host: "h"}
	if !errors.Is(mapGuard(be, false), ErrActionRejected) || errors.Is(mapGuard(be, true), ErrActionRejected) {
		t.Error("address refusal classification does not depend on sent")
	}
}

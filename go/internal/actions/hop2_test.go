package actions

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
)

type fakeRes map[string]string

func (f fakeRes) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ip, ok := f[host]; ok {
		return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
	}
	return nil, errors.New("no such host")
}

// RGT-537 review: the first request is sent and answered with a redirect to a
// host that resolves to a private address. The guard refuses the dial of hop 2
// (the client returns no response), but the request to hop 1 already ran, so
// the answer is a plain execution error (500) with an ACTION_EXECUTED row,
// never a 422 the caller may retry.
func TestHop2DialRefusalAfterSendIsExecuted(t *testing.T) {
	for _, action := range []string{"http_post_with_auth", "http_get_with_auth"} {
		t.Run(action, func(t *testing.T) {
			var hits atomic.Int64
			var srvURL string
			mux := http.NewServeMux()
			mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				u, _ := url.Parse(srvURL)
				http.Redirect(w, r, "https://internal.example.com:"+u.Port()+"/x", http.StatusTemporaryRedirect)
			})
			srv, cfg := tlsServer(t, mux)
			srvURL = srv.URL
			u, _ := url.Parse(srv.URL)
			cfg.AllowPrivateNetwork = false
			cfg.MaxRedirects = 3
			cfg.Resolver = fakeRes{"example.com": "93.184.216.34", "internal.example.com": "10.0.0.5"}
			cfg.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", u.Host)
			}
			sink := &execSink{}
			cfg.OnExecuted = sink.hook
			r := registry(t, cfg)
			params := map[string]any{"url": "https://example.com:" + u.Port() + "/r"}
			if action == "http_post_with_auth" {
				params["body"] = "x"
			}
			_, err := r.Execute(useCtx(), action, []byte(testSecret), params)
			if err == nil || !errors.Is(err, ErrActionExecution) {
				t.Fatalf("err = %v", err)
			}
			if errors.Is(err, ErrActionRejected) {
				t.Errorf("hop-2 refusal after a sent request is classified rejected: %v", err)
			}
			if hits.Load() != 1 || len(sink.rows) != 1 {
				t.Errorf("hits=%d ACTION_EXECUTED rows=%d, want 1 and 1", hits.Load(), len(sink.rows))
			}
		})
	}
}

package actions

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// RGT-509: the vault's own address is refused at four layers; each is tested
// on its own so that removing one of them fails a test.

func TestOwnAddressMatching(t *testing.T) {
	withLAN := func(t *testing.T, ips ...string) {
		old := interfaceAddrs
		interfaceAddrs = func() ([]net.Addr, error) {
			var out []net.Addr
			for _, s := range ips {
				out = append(out, &net.IPNet{IP: net.ParseIP(s), Mask: net.CIDRMask(24, 32)})
			}
			return out, nil
		}
		t.Cleanup(func() { interfaceAddrs = old })
	}
	withLAN(t, "192.0.2.77", "127.0.0.1")

	type c struct {
		own  string
		host string
		port int
		name bool // isOwnName
		ip   string
		isIP bool // isOwnIP(ip)
	}
	for _, tc := range []c{
		// a loopback bind: every loopback name and address, same port only
		{"127.0.0.1:8765", "127.0.0.1", 8765, true, "127.0.0.1", true},
		{"127.0.0.1:8765", "localhost", 8765, true, "::1", true},
		{"127.0.0.1:8765", "localhost.", 8765, true, "127.0.0.2", true},
		{"127.0.0.1:8765", "LOCALHOST.", 8765, true, "::ffff:127.0.0.1", true},
		{"127.0.0.1:8765", "[::1]", 8765, true, "127.0.0.1", true},
		{"127.0.0.1:8765", "localhost", 8766, false, "127.0.0.1", false},
		{"127.0.0.1:8765", "example.com", 8765, false, "93.184.216.34", false},
		{"127.0.0.1:8765", "192.0.2.77", 8765, false, "192.0.2.77", false}, // a loopback bind is not on the LAN
		// a wildcard bind: loopback and every local interface address
		{":8765", "localhost", 8765, true, "127.0.0.1", true},
		{"0.0.0.0:8765", "localhost.", 8765, true, "127.0.0.1", true},
		{"[::]:8765", "[::1]", 8765, true, "::1", true},
		{"0.0.0.0:8765", "192.0.2.77", 8765, false, "192.0.2.77", true}, // the LAN address: only after DNS
		{"0.0.0.0:8765", "192.0.2.77", 80, false, "192.0.2.77", false},
		{"0.0.0.0:8765", "192.0.2.78", 8765, false, "192.0.2.78", false}, // not a local address
		// a bind to one LAN address
		{"192.0.2.77:8765", "192.0.2.77", 8765, true, "192.0.2.77", true},
		{"192.0.2.77:8765", "localhost", 8765, false, "127.0.0.1", false},
		{"192.0.2.77:8765", "[::ffff:192.0.2.77]", 8765, false, "::ffff:192.0.2.77", true}, // the mapped form of the bound address
		// a named bind matches that name
		{"vault.internal:8765", "VAULT.internal.", 8765, true, "10.1.1.1", false},
	} {
		cfg := &Config{OwnAddresses: []string{tc.own}}
		if got := cfg.isOwnName(tc.host, tc.port); got != tc.name {
			t.Errorf("isOwnName(%s | %s:%d) = %v", tc.own, tc.host, tc.port, got)
		}
		if got := cfg.isOwnIP(netip.MustParseAddr(tc.ip), tc.port); got != tc.isIP {
			t.Errorf("isOwnIP(%s | %s:%d) = %v", tc.own, tc.ip, tc.port, got)
		}
	}
	// no own address configured: nothing is refused
	if (&Config{}).isOwnName("localhost", 1) || (&Config{}).isOwnIP(netip.MustParseAddr("127.0.0.1"), 1) {
		t.Fatal("empty config refuses")
	}
	// the replaceable set (serve fills it after it listened)
	set := NewAddrSet(":0")
	cfg := &Config{OwnAddrSet: set}
	if cfg.isOwnName("localhost", 4242) {
		t.Fatal("port 0 entry matched a real port")
	}
	set.Set("127.0.0.1:4242")
	if !cfg.isOwnName("localhost", 4242) || !cfg.isOwnIP(netip.MustParseAddr("127.0.0.1"), 4242) {
		t.Fatal("updated set not used")
	}
}

// Each hook method on its own.
func TestOwnCheckLayers(t *testing.T) {
	cfg := &Config{OwnAddresses: []string{"127.0.0.1:9000"}}
	o := ownCheck{cfg}
	ctx := context.Background()
	if err := o.CheckDial(ctx, "localhost.", 9000); err != errOwnDial {
		t.Errorf("CheckDial: %v", err)
	}
	if err := o.CheckDial(ctx, "localhost", 9001); err != nil {
		t.Errorf("CheckDial other port: %v", err)
	}
	u, _ := url.Parse("https://LOCALHOST.:9000/x")
	if err := o.CheckRedirect(ctx, nil, u); err != errOwnRedirect {
		t.Errorf("CheckRedirect: %v", err)
	}
	u2, _ := url.Parse("https://example.com:9000/x")
	if err := o.CheckRedirect(ctx, nil, u2); err != nil {
		t.Errorf("CheckRedirect other host: %v", err)
	}
	if err := o.CheckAddr(ctx, "anything.example", netip.MustParseAddr("::ffff:127.0.0.1"), 9000); err != errOwnResolved {
		t.Errorf("CheckAddr: %v", err)
	}
	if err := o.CheckAddr(ctx, "anything.example", netip.MustParseAddr("93.184.216.34"), 9000); err != nil {
		t.Errorf("CheckAddr public: %v", err)
	}
	// the warn-mode loopback block
	n := noLoopback{}
	if n.CheckDial(ctx, "LOCALHOST.", 1) == nil || n.CheckAddr(ctx, "x", netip.MustParseAddr("127.9.9.9"), 1) == nil ||
		n.CheckAddr(ctx, "x", netip.MustParseAddr("::ffff:127.0.0.1"), 1) == nil || n.CheckRedirect(ctx, nil, u) == nil {
		t.Error("noLoopback let loopback through")
	}
	if n.CheckDial(ctx, "example.com", 1) != nil || n.CheckAddr(ctx, "x", netip.MustParseAddr("10.0.0.1"), 1) != nil {
		t.Error("noLoopback refused a non-loopback destination")
	}
}

func ownEnv(t *testing.T) (srv string, port string, hits *atomic.Int64, cfg Config) {
	t.Helper()
	hits = &atomic.Int64{}
	s, cfg := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "https://"+r.URL.Query().Get("to")+"/own", http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	port = s.URL[strings.LastIndex(s.URL, ":")+1:]
	return s.URL, port, hits, cfg
}

func wantOwn(t *testing.T, err error, where string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "own address") || !strings.Contains(err.Error(), "("+where+")") {
		t.Fatalf("want the own-address refusal at %q, got: %v", where, err)
	}
}

// Layer 1: the request URL. Run in warn mode with an unlisted secret and a
// NAMED own address: refusing before the destination check means no
// DESTINATION_REFUSED row is written.
func TestOwnAddressFirstHop(t *testing.T) {
	e := newDestEnv(t)
	e.offLoopback()
	r := e.registry(allowAllRules, DestinationsWarn, func(c *Config) { c.OwnAddresses = []string{"a.test:" + e.aPort} })
	_, err := e.get(r, &githubUse, e.aURL("/"))
	wantOwn(t, err, "request URL")
	if e.auditCount() != 0 {
		t.Fatalf("the request reached the destination check (%d audit rows)", e.auditCount())
	}
	if e.aConns.Load() != 0 {
		t.Fatal("connected to the own address")
	}
}

// Layer 2: a redirect hop (the first URL is fine; the hop names the own
// address by a name the first request never used).
func TestOwnAddressRedirectHop(t *testing.T) {
	srv, port, hits, cfg := ownEnv(t)
	cfg.MaxRedirects = 2
	// own = this very server, reached through the redirect as localhost.
	s2, _, hits2, _ := ownEnv(t)
	own := s2[strings.LastIndex(s2, ":")+1:]
	cfg.OwnAddresses = []string{"127.0.0.1:" + own}
	r := registry(t, cfg)
	_, err := run(t, r, "http_get_with_auth", map[string]any{"url": srv + "/hop?to=LOCALHOST.:" + own})
	wantOwn(t, err, "redirect hop")
	if hits2.Load() != 0 || hits.Load() != 1 {
		t.Fatalf("hits: own=%d first=%d", hits2.Load(), hits.Load())
	}
	_ = port
}

// Layer 3: the name handed to the dial. (Reached on its own only through the
// hooks, so the hook is exercised directly in TestOwnCheckLayers; here the
// end-to-end path shows the name layer refuses before DNS.)
func TestOwnAddressNameBeforeDNS(t *testing.T) {
	res := &fakeResolver{table: map[string][]string{}}
	_, port, hits, cfg := ownEnv(t)
	cfg.Resolver = res
	cfg.OwnAddresses = []string{"0.0.0.0:" + port}
	r := registry(t, cfg)
	_, err := run(t, r, "http_get_with_auth", map[string]any{"url": "https://localhost.:" + port + "/"})
	wantOwn(t, err, "request URL")
	if hits.Load() != 0 || res.calls.Load() != 0 {
		t.Fatalf("hits=%d lookups=%d", hits.Load(), res.calls.Load())
	}
}

// Layer 4: the address the name resolved to. The name is not the server's;
// the address is (loopback, the bound address, or any interface address of a
// wildcard bind).
func TestOwnAddressResolved(t *testing.T) {
	old := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.77"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	t.Cleanup(func() { interfaceAddrs = old })
	_, port, hits, cfg := ownEnv(t)
	for _, tc := range []struct{ own, answer string }{
		{"127.0.0.1:" + port, "127.0.0.1"},        // public name, loopback A record
		{"127.0.0.1:" + port, "::ffff:127.0.0.1"}, // mapped
		{"0.0.0.0:" + port, "192.0.2.77"},         // wildcard bind, LAN address
		{":" + port, "127.0.0.9"},
	} {
		c := cfg
		c.Resolver = &fakeResolver{table: map[string][]string{"alias.example": {tc.answer}}}
		c.OwnAddresses = []string{tc.own}
		r := registry(t, c)
		_, err := run(t, r, "http_get_with_auth", map[string]any{"url": "https://alias.example:" + port + "/"})
		wantOwn(t, err, "resolved address")
		if hits.Load() != 0 {
			t.Fatalf("%s -> %s: reached the server", tc.own, tc.answer)
		}
	}
	// not the own address: dialled normally (DialFunc seam: nothing listens at 10.9.9.9)
	var dialled atomic.Int64
	c := cfg
	c.Resolver = &fakeResolver{table: map[string][]string{"other.example": {"10.9.9.9"}}}
	c.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		dialled.Add(1)
		return nil, fmt.Errorf("stop")
	}
	c.OwnAddresses = []string{"127.0.0.1:" + port}
	_, _ = run(t, registry(t, c), "http_get_with_auth", map[string]any{"url": "https://other.example:" + port + "/"})
	if dialled.Load() == 0 {
		t.Fatal("a destination that is not the own address was refused")
	}
}

// The IPv4-mapped literal of the vault's own bind address is the same socket:
// only the unmapping in isOwnIP stands between it and the vault.
func TestOwnAddressMappedLiteralURL(t *testing.T) {
	var dials atomic.Int64
	_, port, hits, cfg := ownEnv(t)
	cfg.OwnAddresses = []string{"192.0.2.77:" + port}
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) { dials.Add(1); return nil, fmt.Errorf("stop") }
	r := registry(t, cfg)
	for _, u := range []string{"https://[::ffff:192.0.2.77]:" + port + "/", "https://[::ffff:c000:24d]:" + port + "/", "https://192.0.2.77:" + port + "/"} {
		_, err := run(t, r, "http_get_with_auth", map[string]any{"url": u})
		if err == nil || !strings.Contains(err.Error(), "own address") {
			t.Errorf("%s: %v", u, err)
		}
	}
	if dials.Load() != 0 || hits.Load() != 0 {
		t.Fatalf("dials=%d hits=%d", dials.Load(), hits.Load())
	}
	// another port is dialled
	_, _ = run(t, r, "http_get_with_auth", map[string]any{"url": "https://[::ffff:192.0.2.77]:1/"})
	if dials.Load() == 0 {
		t.Fatal("a different port was refused")
	}
}

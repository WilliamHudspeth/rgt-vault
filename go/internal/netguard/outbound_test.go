package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	for _, h := range []string{"localhost", "LOCALHOST", "localhost.", "LOCALHOST.", "127.0.0.1", "127.1.2.3", "::1", "[::1]", "::ffff:127.0.0.1"} {
		if !IsLoopbackHost(h) {
			t.Errorf("%q should be loopback", h)
		}
	}
	for _, h := range []string{
		"", "example.com", "localhost.example.com", "127.0.0.1.example.com", "10.0.0.5", "0.0.0.0",
		"169.254.169.254", "::", "fe80::1", "::1%25lo", "::1%lo", "2130706433", "0x7f.1", "127.1", "foo.localhost", "localhost..", ".",
	} {
		if IsLoopbackHost(h) {
			t.Errorf("%q must not be loopback", h)
		}
	}
}

// RGT-509: webhook and action URLs: https, or http only to loopback, with an
// explicit override for any other http host.
func TestCheckOutboundURL(t *testing.T) {
	ok := []string{
		"https://hooks.example.com/services/T0/B0/xyz", "HTTPS://hooks.example.com/", "https://203.0.113.9:8443/x",
		"http://127.0.0.1:9000/hook", "http://localhost/hook", "http://[::1]:8080/", "http://LOCALHOST:1/",
	}
	for _, u := range ok {
		if err := CheckOutboundURL(u, false); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	type bad struct {
		url    string
		reason Reason
	}
	for _, b := range []bad{
		{"http://hooks.example.com/x", ReasonScheme},
		{"http://10.0.0.5/x", ReasonScheme},
		{"HTTP://example.com/x", ReasonScheme},
		{"http://localhost.evil.example/x", ReasonScheme},
		{"http://127.0.0.1.evil.example/x", ReasonScheme},
		{"ftp://example.com/", ReasonScheme},
		{"file:///etc/passwd", ReasonHost},
		{"gopher://example.com/", ReasonScheme},
		{"javascript:alert(1)", ReasonHost},
		{"//example.com/x", ReasonScheme},
		{"example.com/x", ReasonHost},
		{"https://", ReasonHost},
		{"https:///path", ReasonHost},
		{"", ReasonURL},
		{"https://user:pw@example.com/x", ReasonUserinfo},
		{"http://user@localhost/x", ReasonUserinfo},
		{"https://exa mple.com/", ReasonURL},
		{"https://example.com/\x00", ReasonURL},
		{"https://é.example/", ReasonURL},
		{"%zz", ReasonURL},
	} {
		err := CheckOutboundURL(b.url, false)
		var be *BlockedError
		if !errors.As(err, &be) || be.Reason != b.reason {
			t.Errorf("%q: got %v, want reason %s", b.url, err, b.reason)
		}
	}
	// the explicit override lifts only the http-to-remote rule
	if err := CheckOutboundURL("http://hooks.example.com/x", true); err != nil {
		t.Errorf("override: %v", err)
	}
	for _, u := range []string{"ftp://example.com/", "https://user:pw@example.com/", "", "https://"} {
		if CheckOutboundURL(u, true) == nil {
			t.Errorf("%q accepted with the override", u)
		}
	}
	// the message names the problem but never the URL (a token may be in the path)
	err := CheckOutboundURL("http://hooks.example.com/services/tok_SECRETPATH", false)
	if err == nil || strings.Contains(err.Error(), "SECRETPATH") || strings.Contains(err.Error(), "hooks.example.com") {
		t.Fatalf("error must not echo the URL: %v", err)
	}
}

func TestGuardHTTPSchemePolicy(t *testing.T) {
	strict, err := NewGuard()
	if err != nil {
		t.Fatal(err)
	}
	// loopback http passes the scheme check (the address policy then applies)
	for _, u := range []string{"http://localhost/", "http://[::1]:80/"} {
		if _, err := strict.CheckURL(u); err != nil {
			var be *BlockedError
			if errors.As(err, &be) && be.Reason == ReasonScheme {
				t.Errorf("%s: loopback http refused by the scheme check: %v", u, err)
			}
		}
	}
	for _, u := range []string{"http://example.com/", "http://203.0.113.9/", "http://localhost.example.com/"} {
		_, err := strict.CheckURL(u)
		var be *BlockedError
		if !errors.As(err, &be) || be.Reason != ReasonScheme {
			t.Errorf("%s: %v", u, err)
		}
	}
	open, _ := NewGuard(WithAllowInsecureHTTP(true))
	if _, err := open.CheckURL("http://example.com/"); err != nil {
		t.Errorf("override: %v", err)
	}
	// a redirect hop is checked by the same rule
	if _, err := strict.checkParsed(&url.URL{Scheme: "http", Host: "example.com", Path: "/next"}); err == nil {
		t.Error("http hop to a remote host accepted")
	}
}

// RGT-509 review: "localhost" passes the http scheme rule by NAME, so it must
// mean loopback when dialled: a resolver (or hosts file) that maps it to a
// public address must never receive the credential in clear text.
func TestLocalhostIsNeverResolved(t *testing.T) {
	res := newFakeResolver(map[string][][]string{"localhost": {{"93.184.216.34"}}, "LOCALHOST": {{"93.184.216.34"}}})
	var dialled []string
	g, err := NewGuard(WithAllowPrivate(true), WithResolver(res),
		WithDialFunc(func(_ context.Context, _, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			return nil, errors.New("stop")
		}))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"localhost", "LocalHost", "localhost.", "LOCALHOST."} {
		dialled = nil
		_, _ = g.DialContext(context.Background(), "tcp", h+":8080")
		if len(dialled) == 0 {
			t.Fatalf("%s: no dial", h)
		}
		for _, a := range dialled {
			if !strings.HasPrefix(a, "127.0.0.1:") && !strings.HasPrefix(a, "[::1]:") {
				t.Fatalf("%s dialled %s", h, a)
			}
		}
	}
	if res.total() != 0 {
		t.Fatalf("localhost was looked up %d time(s)", res.total())
	}
	// and without the private-network switch it is refused like any loopback
	g2, _ := NewGuard(WithResolver(res))
	if _, err := g2.DialContext(context.Background(), "tcp", "localhost:8080"); err == nil {
		t.Fatal("localhost dialled without --allow-private-network")
	}
}

// The guard and the shared webhook check accept and refuse the same
// URLs (the review's differential probes).
func TestSchemeDecisionsAgree(t *testing.T) {
	g, _ := NewGuard(WithAllowPrivate(true))
	for _, u := range []string{
		"HTTPS://example.com/", "HtTp://localhost/", "http://127.0.0.1.evil.com/", "http://localhost.evil.com/", "http://[::1]/",
		"http://127.1/", "http://0x7f.1/", "http://2130706433/", "http://127.0.0.1@evil.com/", "http://[::1%25lo]/",
		// the same forms over https: the host rules apply to every scheme
		"https://127.1/", "https://0x7f.1/", "https://2130706433/", "https://0177.0.0.1/", "https://127.0.0.01/", "https://127.0.0.1@evil.com/",
		"https://[::1%25lo]/", "https://[fe80::1%25lo]/", "https://localhost./", "https://example.com./", "https://exa%6dple.com/",
		"https://%31%32%37.0.0.1/", "https://example.com:0/", "https://xn--e1afmkfd.example/", "https://under_score.example/",
		"https://１２７.０.０.１/", "https://-.example/", "https://a..example/", "https://" + strings.Repeat("a", 64) + ".example/",
		"https://user@example.com/", "https://:pw@example.com/", "https://example.com:80:80/", "https://[::ffff:127.0.0.1]/",
		"http://[fe80::1%25lo]/", "http://localhost./", "http://LOCALHOST/", "http://127.255.255.254/", "http://[::ffff:127.0.0.1]/",
		"http://[::ffff:7f00:1]/", "http://[0:0:0:0:0:0:0:1]/", "http://[::127.0.0.1]/", "http://0177.0.0.1/", "http://127.0.0.01/",
		"http://localhost\\@evil.com/", "http://evil.com#@localhost/", "http://evil.com?@localhost/", "http:localhost/", "http:/localhost/",
		"http:///localhost/", "http://localhost%2eevil.com/", "http://[::1]:80@evil/", "http://foo.localhost/", "http://localhost.localdomain/",
		"http://127.0.0.1:80:80/", "http://[::1]x/",
	} {
		_, gerr := g.CheckURL(u)
		oerr := CheckOutboundURL(u, false)
		if (gerr == nil) != (oerr == nil) {
			t.Errorf("%q: guard err=%v, outbound err=%v", u, gerr, oerr)
		}
		// anything the loopback rule lets through is a loopback host
		if oerr == nil && strings.HasPrefix(strings.ToLower(u), "http:") {
			pu, _ := url.Parse(u)
			if !IsLoopbackHost(pu.Hostname()) {
				t.Errorf("%q accepted over http but %q is not loopback", u, pu.Hostname())
			}
		}
	}
}

func TestCheckOutboundURLPorts(t *testing.T) {
	for _, u := range []string{"http://localhost:0/", "https://example.com:0/", "https://example.com:65536/", "http://127.0.0.1:99999/", "https://example.com:-1/", "https://example.com:abc/"} {
		if err := CheckOutboundURL(u, false); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://localhost:1/", "https://example.com:65535/", "http://[::1]:8080/"} {
		if err := CheckOutboundURL(u, false); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestWithHostCheckChains(t *testing.T) {
	deny := func(name string) HostCheck { return &recordingCheck{refuse: name} }
	ctx := WithHostCheck(WithHostCheck(context.Background(), deny("a.example")), deny("b.example"))
	hc := hostCheckFrom(ctx)
	if hc.CheckDial(ctx, "a.example", 443) == nil || hc.CheckDial(ctx, "b.example", 443) == nil {
		t.Fatal("both checks must apply")
	}
	if err := hc.CheckDial(ctx, "c.example", 443); err != nil {
		t.Fatalf("unlisted: %v", err)
	}
}

type addrCheck struct {
	seen   []string
	refuse netip.Addr
}

func (a *addrCheck) CheckDial(context.Context, string, int) error            { return nil }
func (a *addrCheck) CheckRedirect(context.Context, *url.URL, *url.URL) error { return nil }
func (a *addrCheck) CheckAddr(_ context.Context, host string, ip netip.Addr, port int) error {
	a.seen = append(a.seen, fmt.Sprintf("%s=%s:%d", host, ip, port))
	if ip == a.refuse {
		return errors.New("refused address")
	}
	return nil
}

// An AddrCheck sees every resolved address before any is dialled, and a
// refusal of one of them refuses the connection (also through a chain).
func TestAddrCheckAfterResolve(t *testing.T) {
	res := newFakeResolver(map[string][][]string{"multi.example": {{"93.184.216.34", "127.0.0.1"}}})
	var dials int
	g, err := NewGuard(WithAllowPrivate(true), WithResolver(res),
		WithDialFunc(func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("stop") }))
	if err != nil {
		t.Fatal(err)
	}
	ac := &addrCheck{refuse: netip.MustParseAddr("127.0.0.1")}
	ctx := WithHostCheck(WithHostCheck(context.Background(), &recordingCheck{}), ac) // chained
	_, err = g.DialContext(ctx, "tcp", "multi.example:8443")
	if err == nil || err.Error() != "refused address" {
		t.Fatalf("got %v", err)
	}
	if dials != 0 {
		t.Fatalf("dialled %d time(s) although one address was refused", dials)
	}
	if len(ac.seen) != 2 || ac.seen[0] != "multi.example=93.184.216.34:8443" || ac.seen[1] != "multi.example=127.0.0.1:8443" {
		t.Fatalf("seen %v", ac.seen)
	}
	// nothing refused: dialled
	ac2 := &addrCheck{}
	_, _ = g.DialContext(WithHostCheck(context.Background(), ac2), "tcp", "multi.example:8443")
	if dials == 0 {
		t.Fatal("not dialled")
	}
}

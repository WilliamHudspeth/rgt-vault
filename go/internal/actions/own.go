package actions

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
)

// RGT-509: the vault's own API is never a destination, and a loopback
// destination needs an explicit entry. The checks run at four layers because
// each sees something the others do not: the first URL, a redirect hop, the
// name handed to the dial (before DNS) and the address it resolved to (after
// DNS, which is what catches "localhost.", a public name with a loopback A
// record, or a LAN address of a server bound to a wildcard).

// AddrSet is a replaceable list of host:port pairs. serve fills it with the
// address it actually bound (so --port 0 works) after the actions exist.
type AddrSet struct{ v atomic.Pointer[[]string] }

// NewAddrSet returns a set holding addrs.
func NewAddrSet(addrs ...string) *AddrSet {
	s := &AddrSet{}
	s.Set(addrs...)
	return s
}

// Set replaces the list.
func (s *AddrSet) Set(addrs ...string) {
	c := append([]string(nil), addrs...)
	s.v.Store(&c)
}

func (s *AddrSet) list() []string {
	if s == nil {
		return nil
	}
	if p := s.v.Load(); p != nil {
		return *p
	}
	return nil
}

// interfaceAddrs is the seam for the addresses of the local interfaces.
var interfaceAddrs = net.InterfaceAddrs

func localIPs() []netip.Addr {
	as, err := interfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range as {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if x, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, x.Unmap())
		}
	}
	return out
}

// portNum is u's port, defaulting from the scheme (0 when malformed; the
// guard has already refused those).
func portNum(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if strings.EqualFold(u.Scheme, "http") {
		return 80
	}
	return 443
}

// normHost lower-cases a host, drops brackets and one trailing dot.
func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

func (c *Config) ownEntries() [][2]string {
	var out [][2]string
	for _, e := range append(append([]string(nil), c.OwnAddresses...), c.OwnAddrSet.list()...) {
		if h, p, err := net.SplitHostPort(e); err == nil {
			out = append(out, [2]string{normHost(h), p})
		}
	}
	return out
}

func isWildcardHost(h string) bool { return h == "" || h == "0.0.0.0" || h == "::" }

// isOwnName reports whether host:port names one of the server's own
// addresses (before DNS): the same name, or a loopback name for a loopback or
// wildcard bind.
func (c *Config) isOwnName(host string, port int) bool {
	host = normHost(host)
	for _, e := range c.ownEntries() {
		if n, err := strconv.Atoi(e[1]); err != nil || n != port {
			continue
		}
		h := e[0]
		if h == host || ((isWildcardHost(h) || netguard.IsLoopbackHost(h)) && netguard.IsLoopbackHost(host)) {
			return true
		}
	}
	return false
}

// isOwnIP reports whether ip:port is one of the server's own addresses (after
// DNS): the bound address, any loopback address for a loopback bind, and
// loopback plus every local interface address for a wildcard bind.
func (c *Config) isOwnIP(ip netip.Addr, port int) bool {
	ip = ip.Unmap()
	for _, e := range c.ownEntries() {
		if n, err := strconv.Atoi(e[1]); err != nil || n != port {
			continue
		}
		h := e[0]
		switch {
		case isWildcardHost(h):
			if ip.IsLoopback() || ip.IsUnspecified() {
				return true
			}
			for _, l := range localIPs() {
				if l == ip {
					return true
				}
			}
		case netguard.IsLoopbackHost(h):
			if ip.IsLoopback() {
				return true
			}
		default:
			if b, err := netip.ParseAddr(h); err == nil && b.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

// A destination refusal (403) per layer; the texts differ so a test (and an
// operator) can tell which layer refused.
func ownErr(where string) error {
	return &Error{kind: ErrDestinationRefused, msg: "destination refused: the vault server's own address is never a destination (" + where + ")."}
}

var (
	errOwnFirst    = ownErr("request URL")
	errOwnRedirect = ownErr("redirect hop")
	errOwnDial     = ownErr("connection")
	errOwnResolved = ownErr("resolved address")
)

// ownCheck is the backstop for redirect hops, the dial and the resolved
// address.
type ownCheck struct{ c *Config }

func (o ownCheck) CheckDial(_ context.Context, host string, port int) error {
	if o.c.isOwnName(host, port) {
		return errOwnDial
	}
	return nil
}

func (o ownCheck) CheckRedirect(_ context.Context, _, next *url.URL) error {
	if o.c.isOwnName(next.Hostname(), portNum(next)) {
		return errOwnRedirect
	}
	return nil
}

func (o ownCheck) CheckAddr(_ context.Context, _ string, ip netip.Addr, port int) error {
	if o.c.isOwnIP(ip, port) {
		return errOwnResolved
	}
	return nil
}

// noLoopback is installed when --destinations=warn relaxes a secret that has
// no entry: that relaxation never reaches loopback, by name or by resolved
// address ("localhost.", a public name with a loopback A record). The warn
// row ("outcome=sent") was written before the name was resolved, so a refusal
// here writes a second row, outcome=refused with its own reason, and its own
// alert: the trail reads "relaxed, then withdrawn at the address check", not a
// request that went out.
type noLoopback struct {
	p      *DestinationPolicy
	use    SecretUse
	action string
}

var errLoopbackNeedsEntry = &Error{kind: ErrDestinationRefused,
	msg: "destination refused: a loopback destination needs an explicit destinations: entry (warn mode does not relax it)."}

func (n noLoopback) refuse(ctx context.Context, host string, port int) error {
	dest := scrubberFrom(ctx).label(net.JoinHostPort(strings.ToLower(strings.Trim(host, "[]")), strconv.Itoa(port)))
	if n.p != nil {
		_ = n.p.record(ctx, DestinationRefusal{Use: n.use, Action: n.action, Destination: dest,
			Reason: ReasonLoopbackNeedsEntry, Mode: n.p.mode})
	}
	return errLoopbackNeedsEntry
}

func (n noLoopback) CheckDial(ctx context.Context, host string, port int) error {
	if netguard.IsLoopbackHost(host) {
		return n.refuse(ctx, host, port)
	}
	return nil
}

func (n noLoopback) CheckRedirect(ctx context.Context, _, next *url.URL) error {
	if netguard.IsLoopbackHost(next.Hostname()) {
		return n.refuse(ctx, next.Hostname(), portNum(next))
	}
	return nil
}

func (n noLoopback) CheckAddr(ctx context.Context, host string, ip netip.Addr, port int) error {
	if ip.Unmap().IsLoopback() {
		return n.refuse(ctx, host, port)
	}
	return nil
}

// IsOwnAddress reports whether host:port (a port as text) is one of the
// server's own addresses by name: for tests of the wiring that cannot see the
// unexported matching.
func (c *Config) IsOwnAddress(host, port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && c.isOwnName(host, n)
}

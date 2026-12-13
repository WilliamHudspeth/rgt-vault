package actions

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
)

// RGT-509: the vault's own API is never a destination, and a loopback
// destination needs an explicit entry. The checks run at four layers because
// each sees something the others do not: the first URL, a redirect hop, the
// name handed to the dial (before DNS) and the address it resolved to (after
// DNS, which is what catches "localhost.", a public name with a loopback A
// record, or a LAN address of a server bound to a wildcard).

// ValidateOwnAddress reports whether e is a usable own address: host:port
// with a port from 0 to 65535 (0 is the configured form of --port 0 before the
// listener bound) and a host that is empty or "0.0.0.0"/"::" (wildcard), an IP
// literal (IPv6 in brackets) or a plain host name. A malformed entry is an
// error, never skipped: skipping it would turn the protection off silently.
func ValidateOwnAddress(e string) error {
	h, p, err := net.SplitHostPort(e)
	if err != nil {
		return fmt.Errorf("own address %q is not host:port (IPv6 hosts need brackets)", e)
	}
	if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("own address %q has an invalid port", e)
	}
	if h == "" {
		return nil
	}
	if strings.ContainsRune(h, '%') {
		return fmt.Errorf("own address %q: zone identifiers are not supported", e)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if len(h) > 253 {
		return fmt.Errorf("own address %q: host name too long", e)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return fmt.Errorf("own address %q: invalid character in the host", e)
		}
	}
	return nil
}

// AddrSet is a replaceable list of host:port pairs. serve fills it with the
// address it actually bound (so --port 0 works) after the actions exist.
type AddrSet struct{ v atomic.Pointer[[]string] }

// NewAddrSet returns a set holding addrs, or an error naming the first
// malformed one (nothing is stored then).
func NewAddrSet(addrs ...string) (*AddrSet, error) {
	s := &AddrSet{}
	return s, s.Set(addrs...)
}

// Set replaces the list. A malformed entry is an error and leaves the list
// as it was.
func (s *AddrSet) Set(addrs ...string) error {
	for _, e := range addrs {
		if err := ValidateOwnAddress(e); err != nil {
			return err
		}
	}
	c := append([]string(nil), addrs...)
	s.v.Store(&c)
	return nil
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

// ownEntry is one parsed own address. any marks an entry that could not be
// parsed: it matches EVERYTHING (fail closed). Entries are validated where
// they are provided, so this is only a backstop.
type ownEntry struct {
	host string
	port int
	any  bool
}

func (c *Config) ownEntries() []ownEntry {
	var out []ownEntry
	for _, e := range append(append([]string(nil), c.OwnAddresses...), c.OwnAddrSet.list()...) {
		h, p, err := net.SplitHostPort(e)
		n, perr := strconv.Atoi(p)
		if err != nil || perr != nil {
			out = append(out, ownEntry{any: true})
			continue
		}
		out = append(out, ownEntry{host: normHost(h), port: n})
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
		if e.any {
			return true
		}
		if e.port != port {
			continue
		}
		h := e.host
		if h == host || ((isWildcardHost(h) || netguard.IsLoopbackHost(h)) && netguard.IsLoopbackHost(host)) {
			return true
		}
	}
	return false
}

// isOwnIP reports whether ip:port is one of the server's own addresses (after
// DNS): the bound address, any loopback address for a loopback bind, loopback
// plus every local interface address for a wildcard bind, and what a named
// entry resolves to (looked up with the actions' own resolver, cached for a
// short time) so the layers agree about a named bind.
func (c *Config) isOwnIP(ctx context.Context, ip netip.Addr, port int) bool {
	ip = ip.Unmap()
	for _, e := range c.ownEntries() {
		if e.any {
			return true
		}
		if e.port != port {
			continue
		}
		h := e.host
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
			if b, err := netip.ParseAddr(h); err == nil {
				if b.Unmap() == ip {
					return true
				}
				continue
			}
			for _, a := range c.resolveOwn(ctx, h) {
				if a == ip {
					return true
				}
			}
		}
	}
	return false
}

// ownResolveCache holds the addresses of named own entries for a short time.
type ownResolveCache struct {
	mu sync.Mutex
	m  map[string]ownResolved
}

type ownResolved struct {
	ips []netip.Addr
	at  time.Time
}

const (
	ownResolveTTL     = 30 * time.Second
	ownResolveTimeout = 2 * time.Second
)

// ownNow is the clock seam of the cache.
var ownNow = time.Now

func (c *Config) resolveOwn(ctx context.Context, name string) []netip.Addr {
	if c.ownCache != nil {
		c.ownCache.mu.Lock()
		if r, ok := c.ownCache.m[name]; ok && ownNow().Sub(r.at) < ownResolveTTL {
			c.ownCache.mu.Unlock()
			return r.ips
		}
		c.ownCache.mu.Unlock()
	}
	var res netguard.Resolver = net.DefaultResolver
	if c.Resolver != nil {
		res = c.Resolver
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ownResolveTimeout)
	defer cancel()
	as, err := res.LookupIPAddr(lctx, name)
	if err != nil {
		return nil // the target's own lookup fails the same way; nothing to match
	}
	var ips []netip.Addr
	for _, a := range as {
		if x, ok := netip.AddrFromSlice(a.IP); ok {
			ips = append(ips, x.Unmap())
		}
	}
	if c.ownCache != nil {
		c.ownCache.mu.Lock()
		if c.ownCache.m == nil {
			c.ownCache.m = map[string]ownResolved{}
		}
		c.ownCache.m[name] = ownResolved{ips: ips, at: ownNow()}
		c.ownCache.mu.Unlock()
	}
	return ips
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

func (o ownCheck) CheckAddr(ctx context.Context, _ string, ip netip.Addr, port int) error {
	if o.c.isOwnIP(ctx, ip, port) {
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

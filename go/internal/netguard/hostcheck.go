package netguard

import (
	"context"
	"net/netip"
	"net/url"
)

// HostCheck is a per-request destination check that travels on the request
// context (RGT-523). The guard consults it as a backstop at the two points
// where the URL that was validated could differ from what is actually used:
// the dial (host:port the transport asks for) and every redirect hop.
type HostCheck interface {
	// CheckDial is called in DialContext with the host and port the
	// transport is about to connect to, before DNS. A non-nil error refuses
	// the connection.
	CheckDial(ctx context.Context, host string, port int) error
	// CheckRedirect is called for every redirect hop that the guard would
	// otherwise follow, before the guard's own checks. first is the original
	// request URL, next the hop.
	CheckRedirect(ctx context.Context, first, next *url.URL) error
}

// AddrCheck is an optional second interface of a HostCheck. CheckAddr is
// called in DialContext after the name was resolved and validated, with every
// address the dial may use (IPv4-mapped IPv6 addresses arrive as they were
// resolved: Unmap them before comparing); a non-nil error refuses the whole
// connection. It exists because CheckDial sees only the name.
type AddrCheck interface {
	CheckAddr(ctx context.Context, host string, ip netip.Addr, port int) error
}

type hostCheckKey struct{}

// WithHostCheck returns ctx carrying hc. A nil hc returns ctx unchanged. A
// check already on ctx is kept: both must pass.
func WithHostCheck(ctx context.Context, hc HostCheck) context.Context {
	if hc == nil {
		return ctx
	}
	if prev := hostCheckFrom(ctx); prev != nil {
		hc = chainCheck{prev, hc}
	}
	return context.WithValue(ctx, hostCheckKey{}, hc)
}

type chainCheck struct{ a, b HostCheck }

func (c chainCheck) CheckDial(ctx context.Context, host string, port int) error {
	if err := c.a.CheckDial(ctx, host, port); err != nil {
		return err
	}
	return c.b.CheckDial(ctx, host, port)
}

func (c chainCheck) CheckRedirect(ctx context.Context, first, next *url.URL) error {
	if err := c.a.CheckRedirect(ctx, first, next); err != nil {
		return err
	}
	return c.b.CheckRedirect(ctx, first, next)
}

func hostCheckFrom(ctx context.Context) HostCheck {
	if ctx == nil {
		return nil
	}
	hc, _ := ctx.Value(hostCheckKey{}).(HostCheck)
	return hc
}

// CheckAddr forwards to the members that implement AddrCheck.
func (c chainCheck) CheckAddr(ctx context.Context, host string, ip netip.Addr, port int) error {
	for _, hc := range []HostCheck{c.a, c.b} {
		if ac, ok := hc.(AddrCheck); ok {
			if err := ac.CheckAddr(ctx, host, ip, port); err != nil {
				return err
			}
		}
	}
	return nil
}

// Package egress keeps outbound requests whose destination the operator did
// not choose (for example a redirect target picked by a remote server) away
// from internal addresses: loopback, private and link-local networks, the
// cloud metadata address 169.254.169.254, and the same addresses hidden
// inside IPv6 (IPv4-mapped, IPv4-compatible, NAT64 and 6to4).
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// ErrInternal is returned (wrapped) when a destination is an internal
// address.
var ErrInternal = errors.New("destination is an internal address")

// internalPrefixes lists special-purpose ranges not covered by the netip
// predicates used in Internal. Sources: the IANA IPv4 and IPv6
// Special-Purpose Address Registries.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network", RFC 791
	netip.MustParsePrefix("100.64.0.0/10"),  // shared address space (CGNAT), RFC 6598
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments, RFC 6890
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking, RFC 2544
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes 255.255.255.255
	netip.MustParsePrefix("100::/64"),       // discard-only, RFC 6666
	netip.MustParsePrefix("2001::/32"),      // Teredo, RFC 4380 (embeds an obfuscated IPv4)
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use IPv4/IPv6 translation, RFC 8215
	netip.MustParsePrefix("fec0::/10"),      // deprecated site-local, RFC 3879
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052
	sixToFour   = netip.MustParsePrefix("2002::/16")    // RFC 3056
)

// Internal reports whether a is an address a remote party must not be able
// to send the gateway to. The zero Addr counts as internal (fail closed).
func Internal(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.WithZone("").Unmap() // ::ffff:a.b.c.d is a.b.c.d
	if a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() {
		return true
	}
	for _, p := range internalPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	if v4, ok := embeddedIPv4(a); ok {
		return Internal(v4)
	}
	return false
}

// embeddedIPv4 extracts an IPv4 address that an IPv6 address routes to:
// IPv4-compatible ::a.b.c.d (RFC 4291 §2.5.5.1, deprecated), the NAT64
// well-known prefix 64:ff9b::/96 (RFC 6052), and 6to4 2002:V4ADDR::/48
// (RFC 3056 §2).
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	var v4 [4]byte
	switch {
	case isZero(b[:12]): // :: and ::1 are caught before this is called
		copy(v4[:], b[12:])
	case nat64Prefix.Contains(a):
		copy(v4[:], b[12:])
	case sixToFour.Contains(a):
		copy(v4[:], b[2:6])
	default:
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(v4), true
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Guard checks destinations before connecting. Hosts passed to Trust (the
// ones the operator named) are dialed as usual; any other host must resolve
// only to non-internal addresses, and the connection goes to an address
// that was checked, so a second DNS answer cannot swap in an internal one.
//
// A Guard is safe for concurrent use. The zero value uses the default
// resolver and dialer.
type Guard struct {
	// LookupNetIP resolves host names; nil uses net.DefaultResolver.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)

	// Dial connects to a checked address; nil uses a zero net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu      sync.RWMutex
	trusted map[string]bool
}

// Trust exempts host (a name or IP literal, without port) from checks.
func (g *Guard) Trust(host string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.trusted == nil {
		g.trusted = make(map[string]bool)
	}
	g.trusted[normalizeHost(host)] = true
}

// Trusted reports whether host was passed to Trust.
func (g *Guard) Trusted(host string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.trusted[normalizeHost(host)]
}

func normalizeHost(h string) string {
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// CheckHost returns the addresses host may be reached at, or an error
// wrapping ErrInternal if host is internal. A trusted host returns
// (nil, nil) without being resolved. Names under "localhost" are refused
// without asking DNS (RFC 6761 §6.3). A name with any internal address is
// refused, so a mixed answer cannot be used to reach the internal one.
func (g *Guard) CheckHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if g.Trusted(host) {
		return nil, nil
	}
	h := normalizeHost(host)
	if a, err := netip.ParseAddr(h); err == nil {
		if Internal(a) {
			return nil, fmt.Errorf("%s: %w", host, ErrInternal)
		}
		return []netip.Addr{a}, nil
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return nil, fmt.Errorf("%s: %w", host, ErrInternal)
	}
	lookup := g.LookupNetIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	addrs, err := lookup(ctx, "ip", h)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s: no addresses", host)
	}
	for _, a := range addrs {
		if Internal(a) {
			return nil, fmt.Errorf("%s resolves to %s: %w", host, a.WithZone(""), ErrInternal)
		}
	}
	return addrs, nil
}

// DialContext has the signature of http.Transport.DialContext. Trusted hosts
// are dialed as given; others are checked with CheckHost and dialed at a
// checked address, trying each in order.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dial := g.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	addrs, err := g.CheckHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if addrs == nil { // trusted
		return dial(ctx, network, addr)
	}
	var firstErr error
	for _, a := range addrs {
		c, err := dial(ctx, network, net.JoinHostPort(a.WithZone("").String(), port))
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

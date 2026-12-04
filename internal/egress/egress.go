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
	"syscall"
	"time"
)

// ErrInternal is returned (wrapped) when a destination is an internal
// address.
var ErrInternal = errors.New("destination is an internal address")

// internalPrefixes lists special-purpose ranges not covered by the netip
// predicates used in Internal. Sources: the IANA IPv4 and IPv6
// Special-Purpose Address Registries.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network", RFC 791
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (CGNAT), RFC 6598
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments, RFC 6890
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1), RFC 5737
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast, RFC 7526
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2), RFC 5737
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3), RFC 5737
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking, RFC 2544
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes 255.255.255.255
	netip.MustParsePrefix("100::/64"),        // discard-only, RFC 6666
	netip.MustParsePrefix("2001::/32"),       // Teredo, RFC 4380 (embeds an obfuscated IPv4)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation, RFC 3849
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use IPv4/IPv6 translation, RFC 8215
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local, RFC 3879
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052
	translated  = netip.MustParsePrefix("::ffff:0:0:0/96") // IPv4-translated, RFC 2765 §2.1
	sixToFour   = netip.MustParsePrefix("2002::/16")       // RFC 3056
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
// IPv4-compatible ::a.b.c.d (RFC 4291 §2.5.5.1, deprecated), IPv4-translated
// ::ffff:0:a.b.c.d (RFC 2765 §2.1, used by SIIT), the NAT64 well-known prefix
// 64:ff9b::/96 (RFC 6052), and 6to4 2002:V4ADDR::/48 (RFC 3056 §2).
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	var v4 [4]byte
	switch {
	case isZero(b[:12]): // :: and ::1 are caught before this is called
		copy(v4[:], b[12:])
	case nat64Prefix.Contains(a), translated.Contains(a):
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
// ones the operator named) are dialed as usual. For any other host,
// DialContext refuses "localhost" names and checks every address the dialer
// is about to connect to (net.Dialer.Control runs after name resolution,
// for each attempt), so a second DNS answer cannot swap in an internal
// address, and the dialer keeps its usual timeout and fast IPv6-to-IPv4
// fallback (RFC 6555).
//
// A Guard is safe for concurrent use. The zero value uses the default
// resolver and a dialer with the same settings as http.DefaultTransport.
type Guard struct {
	// LookupNetIP resolves host names for CheckHost; nil uses
	// net.DefaultResolver.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)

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

// CheckLiteral refuses host if it is an internal IP literal or a name under
// "localhost" (RFC 6761 §6.3), without resolving anything. It returns
// whether host was an IP literal. Use it where the name is resolved
// elsewhere, such as by an HTTP proxy.
func (g *Guard) CheckLiteral(host string) (isIP bool, err error) {
	if g.Trusted(host) {
		return false, nil
	}
	h := normalizeHost(host)
	if a, err := netip.ParseAddr(h); err == nil {
		if Internal(a) {
			return true, fmt.Errorf("%s: %w", host, ErrInternal)
		}
		return true, nil
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false, fmt.Errorf("%s: %w", host, ErrInternal)
	}
	return false, nil
}

// CheckHost returns an error wrapping ErrInternal if host is internal: an
// internal IP literal, a "localhost" name, or a name with any internal
// address, so a mixed answer cannot be used to reach the internal one.
// Trusted hosts pass without being resolved.
func (g *Guard) CheckHost(ctx context.Context, host string) error {
	if g.Trusted(host) {
		return nil
	}
	isIP, err := g.CheckLiteral(host)
	if err != nil || isIP {
		return err
	}
	lookup := g.LookupNetIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	addrs, err := lookup(ctx, "ip", normalizeHost(host))
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if Internal(a) {
			return fmt.Errorf("%s resolves to %s: %w", host, a.WithZone(""), ErrInternal)
		}
	}
	return nil
}

// newDialer matches the dialer of http.DefaultTransport.
func newDialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
}

// control refuses a connection to an internal address. address is the
// resolved "ip:port" the dialer is about to connect to.
func control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%s: %w", address, ErrInternal) // fail closed
	}
	if Internal(ap.Addr()) {
		return fmt.Errorf("%s: %w", ap.Addr().WithZone(""), ErrInternal)
	}
	return nil
}

// DialContext has the signature of http.Transport.DialContext. Trusted
// hosts are dialed as given; for others, "localhost" names are refused and
// every address the dialer connects to is checked.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := newDialer()
	if g.Trusted(host) {
		return d.DialContext(ctx, network, addr)
	}
	if _, err := g.CheckLiteral(host); err != nil {
		return nil, err
	}
	d.Control = control
	return d.DialContext(ctx, network, addr)
}

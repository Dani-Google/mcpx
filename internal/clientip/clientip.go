// Package clientip works out the address of the client that made a request,
// for the audit log.
//
// The direct peer (r.RemoteAddr, without its port) is the default. Only when
// the peer is inside a configured trusted_proxies range is X-Forwarded-For
// read, because any client can send that header. The Forwarded header
// (RFC 7239) is not supported.
package clientip

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Resolver turns a request into a client IP string. A nil Resolver, or one
// built from an empty list, returns the direct peer address and never reads
// forwarding headers.
type Resolver struct {
	trusted []netip.Prefix
}

// New builds a Resolver from CIDR ranges ("10.0.0.0/8", "2001:db8::/32") or
// single addresses, which count as /32 or /128.
func New(entries []string) (*Resolver, error) {
	r := &Resolver{}
	for i, raw := range entries {
		s := strings.TrimSpace(raw)
		var p netip.Prefix
		var err error
		switch {
		case s == "":
			return nil, fmt.Errorf("trusted_proxies[%d]: empty entry", i)
		case strings.Contains(s, "/"):
			if p, err = netip.ParsePrefix(s); err == nil && p.Addr().Is4In6() {
				// Peers are unmapped to IPv4 before matching, so an
				// IPv4-mapped range must be an IPv4 range to ever match.
				if p.Bits() < 96 {
					err = fmt.Errorf("IPv4-mapped IPv6 ranges must be at least /96; write the range as IPv4")
				} else {
					p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
				}
			}
		default:
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				if a.Zone() != "" {
					err = fmt.Errorf("zones are not allowed")
				} else {
					a = a.Unmap()
					p = netip.PrefixFrom(a, a.BitLen())
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies[%d]: %q is not a CIDR range or IP address: %w", i, raw, err)
		}
		r.trusted = append(r.trusted, p)
	}
	return r, nil
}

// Active reports whether any trusted proxy is configured.
func (r *Resolver) Active() bool { return r != nil && len(r.trusted) > 0 }

func (r *Resolver) isTrusted(a netip.Addr) bool {
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IP returns the client address for req, without a port. If the peer address
// cannot be parsed, the raw host part is returned as is.
func (r *Resolver) IP(req *http.Request) string {
	peer, ok := parseAddr(req.RemoteAddr)
	if !ok {
		return rawHost(req.RemoteAddr)
	}
	if !r.Active() || !r.isTrusted(peer) {
		return peer.String()
	}
	// Peer is a trusted proxy: walk X-Forwarded-For from the right. Every
	// header line counts, in order; each trusted proxy appends the address it
	// received the request from.
	var entries []string
	for _, v := range req.Header.Values("X-Forwarded-For") {
		entries = append(entries, strings.Split(v, ",")...)
	}
	if len(entries) == 0 || (len(entries) == 1 && strings.TrimSpace(entries[0]) == "") {
		return peer.String()
	}
	var leftmost netip.Addr
	for i := len(entries) - 1; i >= 0; i-- {
		a, ok := parseAddr(entries[i])
		if !ok {
			// The chain cannot be trusted past a garbled entry: fall back to
			// the peer rather than guess.
			return peer.String()
		}
		if !r.isTrusted(a) {
			return a.String()
		}
		leftmost = a
	}
	return leftmost.String() // every hop is trusted
}

// parseAddr accepts "ip", "ip:port", "[ip]", "[ip]:port", with an optional
// IPv6 zone. The result has no zone and IPv4-mapped IPv6 is unmapped.
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.WithZone("").Unmap(), true
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
		if a, err := netip.ParseAddr(s); err == nil {
			return a.WithZone("").Unmap(), true
		}
		return netip.Addr{}, false
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			return a.WithZone("").Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func rawHost(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

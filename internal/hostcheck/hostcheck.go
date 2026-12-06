// Package hostcheck refuses requests whose Host header is not on an allow
// list. It closes the gap the Origin check cannot: after a DNS rebind a
// browser treats the attacker's page as same-origin with the gateway and may
// omit Origin on GET requests, but it still sends the attacker's domain as
// Host. The MCP Streamable HTTP transport asks servers to guard against DNS
// rebinding and recommends running locally on localhost only and
// authenticating (spec 2026-07-28, Security).
//
// Only the request's own Host is read (Go uses the authority of an
// absolute-form request target when there is one, as RFC 9112 requires).
// X-Forwarded-Host, Forwarded and similar headers are client-controlled and
// are never consulted.
package hostcheck

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/httperr"
)

type entry struct {
	host string // lower case, no brackets, no trailing dot; IPs in canonical form
	port string // "" = any port
}

// Matcher decides whether a Host header value is allowed. A nil Matcher, or
// one built from an empty list or a list containing "*", allows everything.
type Matcher struct {
	entries  []entry
	allowAll bool
}

// New builds a Matcher from entries such as "localhost", "gw.example.com:8443",
// "127.0.0.1", "[::1]", "::1" or "[::1]:8080". An entry without a port matches
// that host on any port; an entry with a port matches only that port (a Host
// without a port counts as 80 or 443). "*" allows every host. An empty list
// allows every host too, so callers decide on defaults.
func New(allowed []string) (*Matcher, error) {
	m := &Matcher{}
	for _, raw := range allowed {
		s := strings.TrimSpace(raw)
		if s == "*" {
			m.allowAll = true
			continue
		}
		e, ok := parse(s, true)
		if !ok {
			return nil, fmt.Errorf("invalid host %q: use a host name or IP, optionally with a port (for example \"gw.example.com\", \"[::1]\" or \"localhost:8080\"); no scheme, path or wildcard; write an IDN in punycode", raw)
		}
		m.entries = append(m.entries, e)
	}
	if len(m.entries) == 0 {
		m.allowAll = true
	}
	return m, nil
}

// Active reports whether the Matcher can refuse anything.
func (m *Matcher) Active() bool { return m != nil && !m.allowAll }

// Allows reports whether the Host header value is permitted.
func (m *Matcher) Allows(host string) bool {
	if !m.Active() {
		return true
	}
	e, ok := parse(host, false)
	if !ok {
		return false
	}
	for _, a := range m.entries {
		if a.host != e.host {
			continue
		}
		if a.port == "" || a.port == e.port {
			return true
		}
		// Host sent without a port: the scheme's default port.
		if e.port == "" && (a.port == "80" || a.port == "443") {
			return true
		}
	}
	return false
}

// parse splits and normalises "host", "host:port", "[v6]" and "[v6]:port".
// With bareV6 (config entries only) an unbracketed IPv6 literal is accepted.
// ok is false for anything that is not one of those forms.
func parse(s string, bareV6 bool) (entry, bool) {
	if s == "" || strings.ContainsAny(s, " \t\r\n/\\@?#%*") || strings.Contains(s, "://") {
		return entry{}, false
	}
	var host, port string
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return entry{}, false
		}
		host = s[1:end]
		rest := s[end+1:]
		if rest != "" {
			if rest[0] != ':' {
				return entry{}, false
			}
			port = rest[1:]
			if port == "" {
				return entry{}, false
			}
		}
		ip := net.ParseIP(host)
		if ip == nil || !strings.Contains(host, ":") {
			return entry{}, false
		}
		host = ip.String()
	case strings.Count(s, ":") > 1:
		if !bareV6 {
			return entry{}, false
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return entry{}, false
		}
		host = ip.String()
	default:
		host = s
		if i := strings.IndexByte(s, ':'); i >= 0 {
			host, port = s[:i], s[i+1:]
			if port == "" {
				return entry{}, false
			}
		}
		host = asciiLower(strings.TrimSuffix(host, "."))
		if !isASCII(host) {
			return entry{}, false
		}
		if host == "" || strings.ContainsAny(host, "[]:") {
			return entry{}, false
		}
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		}
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return entry{}, false
		}
	}
	return entry{host: host, port: port}, true
}

// DefaultsFor returns the hosts to allow when the gateway listens on a
// loopback address (a loopback IP or "localhost") and no list is configured:
// localhost, 127.0.0.1 and [::1], plus the listen host itself when it is
// another loopback IP. It returns nil for any other listen address, where
// the check is off unless configured.
func DefaultsFor(listen string) []string {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	out := []string{"localhost", "127.0.0.1", "[::1]"}
	if strings.EqualFold(host, "localhost") {
		return out
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil
	}
	if s := ip.String(); s != "127.0.0.1" && s != "::1" {
		out = append(out, s)
	}
	return out
}

// Middleware refuses, with 403 and code host_not_allowed, every request whose
// Host is not allowed. onReject, if set, is called first with the raw Host.
func Middleware(m *Matcher, onReject func(r *http.Request, host string), next http.Handler) http.Handler {
	if !m.Active() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.Allows(r.Host) {
			if onReject != nil {
				onReject(r, r.Host)
			}
			httperr.Write(w, http.StatusForbidden, httperr.CodeHostNotAllowed, "host not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// asciiLower lower-cases A-Z only. strings.ToLower would also fold some
// non-ASCII characters (the Kelvin sign) onto ASCII letters.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

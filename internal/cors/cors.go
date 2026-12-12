// Package cors provides CORS middleware for browser-based MCP clients.
//
// When MCP clients run in browsers (web-based IDEs, dashboards, custom UIs),
// they need CORS headers to connect to the gateway. This middleware handles
// preflight requests and adds the appropriate headers.
//
// It also enforces the Origin rule of the MCP Streamable HTTP transport
// ("Servers MUST validate the Origin header on all incoming connections to
// prevent DNS rebinding attacks. If the Origin header is present and invalid,
// servers MUST respond with HTTP 403 Forbidden"): when the allowed origins are
// an explicit list, a request whose Origin is not on it is refused with 403,
// whatever its method. A request without an Origin header, and a list that
// contains "*", are not affected.
package cors

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/rohitgollarahalli/mcpx/internal/httperr"
)

// Config holds CORS configuration.
type Config struct {
	// AllowedOrigins is the list of origins permitted to access the gateway.
	// Use ["*"] to allow all origins (not recommended for production). With
	// an explicit list, a request carrying any other Origin gets 403; an
	// empty list therefore refuses every request that has an Origin.
	AllowedOrigins []string

	// AllowedMethods is sent as Access-Control-Allow-Methods. Entries are
	// trimmed and blank ones dropped; when nothing is left it defaults to
	// GET, POST, DELETE, OPTIONS.
	AllowedMethods []string

	// AllowedHeaders is sent as Access-Control-Allow-Headers. Entries are
	// trimmed and blank ones dropped; when nothing is left it defaults to
	// Content-Type, Authorization, X-API-Key, X-Request-ID, Mcp-Session-Id,
	// MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID.
	AllowedHeaders []string

	// MaxAge is the preflight cache duration in seconds. Defaults to 86400 (24h).
	MaxAge string

	// OnReject, if set, is called for each request refused with 403 because
	// of its Origin. origin is the raw header value ("" when the header was
	// present but empty or repeated).
	OnReject func(r *http.Request, origin string)
}

// normalizeOrigin puts an origin in a comparable form: trimmed, lower case,
// without a trailing slash and without the scheme's default port. Browsers
// already send origins this way; it makes the configured side forgiving.
func normalizeOrigin(o string) string {
	o = strings.ToLower(strings.TrimSpace(o))
	o = strings.TrimSuffix(o, "/")
	switch {
	case strings.HasPrefix(o, "https://"):
		o = strings.TrimSuffix(o, ":443")
	case strings.HasPrefix(o, "http://"):
		o = strings.TrimSuffix(o, ":80")
	}
	return o
}

// exposeHeaders is sent as Access-Control-Expose-Headers. A server may return
// the session id in an Mcp-Session-Id response header and the client must
// send it back on every later request (MCP Streamable HTTP, Session
// Management). OAuth clients also need to read WWW-Authenticate on 401
// responses to discover protected resource metadata. Neither header is
// CORS-safelisted, so page JavaScript can read them only when exposed.
//
// WWW-Authenticate is exposed only when the gateway wrote the challenge. A
// backend's own challenge (see MarkUpstreamChallenge) is still sent to the
// client but not exposed, so page JavaScript cannot read it.
const exposeHeaders = "Mcp-Session-Id, WWW-Authenticate"

// exposeHeadersUpstream is used when the reply carries a backend's challenge.
const exposeHeadersUpstream = "Mcp-Session-Id"

type ctxKey struct{}

// MarkUpstreamChallenge records that the reply being built carries a
// WWW-Authenticate header that came from a backend, not from the gateway. It
// does nothing outside a request served by Middleware.
func MarkUpstreamChallenge(ctx context.Context) {
	if f, ok := ctx.Value(ctxKey{}).(*atomic.Bool); ok {
		f.Store(true)
	}
}

// exposeWriter swaps the Expose-Headers value just before the reply header is
// sent, once the proxy has said whether a backend's challenge is in it.
type exposeWriter struct {
	http.ResponseWriter
	upstream *atomic.Bool
	// own is the gateway's CORS headers and Vary, taken before the backend
	// is called. ReverseProxy clears the header map after an interim reply
	// (103 Early Hints), so the final reply gets them back from here.
	own  http.Header
	sent bool
}

func newExposeWriter(w http.ResponseWriter, upstream *atomic.Bool) *exposeWriter {
	own := http.Header{}
	for k, v := range w.Header() {
		if strings.HasPrefix(k, "Access-Control-") || k == "Vary" {
			own[k] = append([]string(nil), v...)
		}
	}
	return &exposeWriter{ResponseWriter: w, upstream: upstream, own: own}
}

func (w *exposeWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// Interim reply: the backend's headers are in the map. Its CORS
		// headers must not go out, and the gateway's own are not meant for
		// an interim reply either.
		h := w.Header()
		for k := range h {
			if strings.HasPrefix(k, "Access-Control-") {
				delete(h, k)
			}
		}
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if !w.sent {
		w.sent = true
		h := w.Header()
		// Put back what a cleared map lost.
		for k, v := range w.own {
			if k == "Vary" {
				for _, want := range v {
					if !containsValue(h["Vary"], want) {
						h.Add("Vary", want)
					}
				}
			} else if _, ok := h[k]; !ok {
				h[k] = append([]string(nil), v...)
			}
		}
		if w.upstream.Load() {
			h.Set("Access-Control-Expose-Headers", exposeHeadersUpstream)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func containsValue(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (w *exposeWriter) Write(b []byte) (int, error) {
	if !w.sent {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *exposeWriter) Flush() {
	if !w.sent {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *exposeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// DefaultConfig returns the default CORS configuration: any origin, and the
// methods and request headers a browser client of the MCP Streamable HTTP
// transport uses (spec 2025-06-18, basic/transports). The client POSTs
// messages, may GET an SSE stream and should DELETE to end a session. After
// initialize it must send Mcp-Session-Id (when the server set one) and
// MCP-Protocol-Version on every request, and it sends Last-Event-ID to
// resume a stream. The 2026-07-28 revision adds Mcp-Method (every request)
// and Mcp-Name (only tools/call, resources/read and prompts/get).
func DefaultConfig() Config {
	return Config{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{
			"Content-Type",
			"Authorization",
			"X-API-Key",
			"X-Request-ID",
			"Mcp-Session-Id",
			"MCP-Protocol-Version",
			"Mcp-Method",
			"Mcp-Name",
			"Last-Event-ID",
		},
		MaxAge: "86400",
	}
}

// headerList joins the non-blank entries of list, trimmed, for a header
// value. When none is left it joins def instead: an empty list means "not
// set", because an empty Allow-Methods or Allow-Headers fails every preflight.
// Config load rejects blank entries; dropping them here keeps a stray one
// from ever producing an empty value or a dangling comma.
func headerList(list, def []string) string {
	kept := make([]string, 0, len(list))
	for _, v := range list {
		if v = strings.TrimSpace(v); v != "" {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		kept = def
	}
	return strings.Join(kept, ", ")
}

// originSet returns the normalised allowed origins and whether "*" is listed.
func originSet(list []string) (origins map[string]bool, allowAll bool) {
	origins = make(map[string]bool, len(list))
	for _, o := range list {
		if strings.TrimSpace(o) == "*" {
			return origins, true
		}
		origins[normalizeOrigin(o)] = true
	}
	return origins, false
}

// OriginGuard enforces only the Origin rule, for routes that carry no CORS
// headers (/health, /servers, /metrics): with an explicit list a request
// whose Origin is not on it gets 403, as in Middleware. With "*" in the list
// it returns next unchanged.
func OriginGuard(cfg Config, next http.Handler) http.Handler {
	origins, allowAll := originSet(cfg.AllowedOrigins)
	if allowAll {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if values, ok := r.Header["Origin"]; ok {
			origin := r.Header.Get("Origin")
			if len(values) != 1 || origin == "" || !origins[normalizeOrigin(origin)] {
				if cfg.OnReject != nil {
					cfg.OnReject(r, strings.Join(values, ", "))
				}
				httperr.Write(w, http.StatusForbidden, httperr.CodeOriginNotAllowed, "origin not allowed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Middleware returns an http.Handler that wraps the given handler with CORS headers.
func Middleware(cfg Config, next http.Handler) http.Handler {
	origins, allowAll := originSet(cfg.AllowedOrigins)

	// Each list falls back to its default on its own.
	def := DefaultConfig()
	methods := headerList(cfg.AllowedMethods, def.AllowedMethods)
	headers := headerList(cfg.AllowedHeaders, def.AllowedHeaders)
	maxAge := cfg.MaxAge
	if maxAge == "" {
		maxAge = "86400"
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowAll {
			// The reply depends on Origin even when it is absent.
			w.Header().Add("Vary", "Origin")
		}
		values, hasOrigin := r.Header["Origin"]
		origin := r.Header.Get("Origin")

		if allowAll {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else if hasOrigin {
			// A repeated header is ambiguous, so it is never valid.
			if len(values) != 1 || origin == "" || !origins[normalizeOrigin(origin)] {
				origin = strings.Join(values, ", ")
				if cfg.OnReject != nil {
					cfg.OnReject(r, origin)
				}
				httperr.Write(w, http.StatusForbidden, httperr.CodeOriginNotAllowed, "origin not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}

		w.Header().Set("Access-Control-Allow-Methods", methods)
		w.Header().Set("Access-Control-Allow-Headers", headers)
		w.Header().Set("Access-Control-Max-Age", maxAge)
		w.Header().Set("Access-Control-Expose-Headers", exposeHeaders)

		// Handle preflight
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		upstream := new(atomic.Bool)
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, upstream))
		next.ServeHTTP(newExposeWriter(w, upstream), r)
	})
}

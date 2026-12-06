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
	"net/http"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/httperr"
)

// Config holds CORS configuration.
type Config struct {
	// AllowedOrigins is the list of origins permitted to access the gateway.
	// Use ["*"] to allow all origins (not recommended for production). With
	// an explicit list, a request carrying any other Origin gets 403; an
	// empty list therefore refuses every request that has an Origin.
	AllowedOrigins []string

	// AllowedMethods defaults to ["GET", "POST", "OPTIONS"].
	AllowedMethods []string

	// AllowedHeaders defaults to common MCP headers.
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

// DefaultConfig returns a sensible default CORS configuration.
func DefaultConfig() Config {
	return Config{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders: []string{
			"Content-Type",
			"Authorization",
			"X-API-Key",
			"X-Request-ID",
			"Mcp-Session-Id",
		},
		MaxAge: "86400",
	}
}

// Middleware returns an http.Handler that wraps the given handler with CORS headers.
func Middleware(cfg Config, next http.Handler) http.Handler {
	origins := make(map[string]bool, len(cfg.AllowedOrigins))
	allowAll := false
	for _, o := range cfg.AllowedOrigins {
		if strings.TrimSpace(o) == "*" {
			allowAll = true
			break
		}
		origins[normalizeOrigin(o)] = true
	}

	methods := strings.Join(cfg.AllowedMethods, ", ")
	headers := strings.Join(cfg.AllowedHeaders, ", ")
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

		// Handle preflight
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

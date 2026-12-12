package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

func TestRebindingWarning(t *testing.T) {
	authOn := &config.AuthConfig{Enabled: true, Type: "bearer", Token: "t"}
	tests := []struct {
		name string
		cfg  config.Config
		warn bool
	}{
		{"loopback, default host check", config.Config{Listen: "127.0.0.1:8080"}, false},
		{"loopback, explicit hosts", config.Config{Listen: "127.0.0.1:8080", AllowedHosts: []string{"localhost"}}, false},
		{"loopback, hosts *", config.Config{Listen: "127.0.0.1:8080", AllowedHosts: []string{"*"}}, true},
		{"loopback, hosts * and auth", config.Config{Listen: "127.0.0.1:8080", AllowedHosts: []string{"*"}, Auth: authOn}, false},
		{"all interfaces, no hosts", config.Config{Listen: ":8080"}, true},
		{"0.0.0.0, no hosts", config.Config{Listen: "0.0.0.0:8080"}, true},
		{"all interfaces, hosts set", config.Config{Listen: ":8080", AllowedHosts: []string{"gw.example.com"}}, false},
		{"all interfaces, auth on", config.Config{Listen: ":8080", Auth: authOn}, false},
		{"public address, no hosts", config.Config{Listen: "10.0.0.5:8080"}, false},
		{"unparsable", config.Config{Listen: "nonsense"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rebindingWarning(&tt.cfg)
			if (got != "") != tt.warn {
				t.Fatalf("warning = %q, want warn=%v", got, tt.warn)
			}
			if got != "" && !strings.Contains(got, "allowed_hosts") {
				t.Errorf("warning does not mention allowed_hosts: %q", got)
			}
		})
	}
}

func TestHostMatcher(t *testing.T) {
	tests := []struct {
		name   string
		listen string
		hosts  []string
		host   string
		want   bool
	}{
		{"loopback default allows localhost", "127.0.0.1:8080", nil, "localhost:8080", true},
		{"loopback default allows 127.0.0.1", "127.0.0.1:8080", nil, "127.0.0.1:8080", true},
		{"loopback default allows [::1]", "127.0.0.1:8080", nil, "[::1]:8080", true},
		{"loopback default refuses attacker", "127.0.0.1:8080", nil, "attacker.example:8080", false},
		{"explicit list replaces defaults", "127.0.0.1:8080", []string{"gw.example.com"}, "localhost", false},
		{"explicit list allows its host", "127.0.0.1:8080", []string{"gw.example.com"}, "gw.example.com", true},
		{"non-loopback, no list: unchanged", ":8080", nil, "attacker.example", true},
		{"non-loopback, list set", ":8080", []string{"gw.example.com"}, "attacker.example", false},
		{"opt out", "127.0.0.1:8080", []string{"*"}, "attacker.example", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := hostMatcher(&config.Config{Listen: tt.listen, AllowedHosts: tt.hosts})
			if got := m.Allows(tt.host); got != tt.want {
				t.Fatalf("Allows(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestHostRejectReason(t *testing.T) {
	if got := hostRejectReason("evil.example"); !strings.HasPrefix(got, "host_not_allowed: ") || !strings.Contains(got, `"evil.example"`) {
		t.Errorf("reason = %q", got)
	}
	if got := hostRejectReason(strings.Repeat("a", 5000)); len(got) > 300 {
		t.Errorf("reason not capped: %d bytes", len(got))
	}
}

func testHandler(t *testing.T, cfg *config.Config) (http.Handler, *metrics.Collector) {
	t.Helper()
	mc := metrics.New()
	sm := stdio.NewManager()
	h, al := buildHandler(cfg, mc, integrity.NewStore(integrity.ModeOff), nil, sm, nil)
	t.Cleanup(func() { _ = al.Close() })
	return h, mc
}

func get(h http.Handler, path, host string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = host
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHostCheckOnEveryRoute(t *testing.T) {
	h, _ := testHandler(t, &config.Config{Listen: "127.0.0.1:8080"})
	for _, path := range []string{"/health", "/servers", "/metrics", "/mcp/x", "/.well-known/oauth-protected-resource"} {
		w := get(h, path, "attacker.example:8080", nil)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"host_not_allowed"`) {
			t.Errorf("%s with bad Host: %d %s", path, w.Code, w.Body.String())
		}
		// X-Forwarded-Host must not rescue a bad Host.
		w = get(h, path, "attacker.example", map[string]string{"X-Forwarded-Host": "localhost"})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: X-Forwarded-Host trusted: %d", path, w.Code)
		}
	}
	for _, host := range []string{"localhost:8080", "127.0.0.1:8080", "[::1]:8080", "LOCALHOST"} {
		if w := get(h, "/health", host, nil); w.Code != http.StatusOK {
			t.Errorf("/health with Host %q: %d", host, w.Code)
		}
	}
	// Refused requests are counted in the HTTP metrics.
	w := get(h, "/metrics", "localhost", nil)
	if !strings.Contains(w.Body.String(), `status_code="4xx"`) {
		t.Errorf("refused requests not counted in metrics:\n%s", w.Body.String())
	}
}

func TestRefusalMetricLabelsAreBounded(t *testing.T) {
	cfg := &config.Config{Listen: "127.0.0.1:8080", Servers: []config.ServerConfig{{Name: "real", URL: "http://127.0.0.1:1", Transport: "http"}}}
	h, _ := testHandler(t, cfg)
	for i := 0; i < 20; i++ {
		get(h, fmt.Sprintf("/mcp/random-%d/x", i), "attacker.example", nil)
	}
	r := httptest.NewRequest("BREW", "/mcp/real/x", nil)
	r.Host = "attacker.example"
	h.ServeHTTP(httptest.NewRecorder(), r)
	body := get(h, "/metrics", "localhost", nil).Body.String()
	if strings.Contains(body, "random-") {
		t.Fatalf("client-chosen server name leaked into metrics:\n%s", body)
	}
	if !strings.Contains(body, `method="OTHER"`) || !strings.Contains(body, `server="unknown"`) {
		t.Fatalf("expected bounded labels:\n%s", body)
	}
}

func TestOriginCheckOnStatusRoutes(t *testing.T) {
	cfg := &config.Config{
		Listen: ":8080",
		CORS:   &config.CORSConfig{Enabled: true, AllowedOrigins: []string{"https://app.example.com"}},
	}
	h, _ := testHandler(t, cfg)
	for _, path := range []string{"/health", "/servers", "/metrics"} {
		if w := get(h, path, "gw", map[string]string{"Origin": "https://evil.example"}); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "origin_not_allowed") {
			t.Errorf("%s with bad Origin: %d %s", path, w.Code, w.Body.String())
		}
		if w := get(h, path, "gw", map[string]string{"Origin": "https://app.example.com"}); w.Code != http.StatusOK {
			t.Errorf("%s with good Origin: %d", path, w.Code)
		}
		if w := get(h, path, "gw", nil); w.Code != http.StatusOK {
			t.Errorf("%s without Origin: %d", path, w.Code)
		}
	}
}

func TestNonLoopbackNoListUnchanged(t *testing.T) {
	h, _ := testHandler(t, &config.Config{Listen: ":8080"})
	if w := get(h, "/health", "anything.example", nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestAbsoluteFormTargetUsesItsAuthority(t *testing.T) {
	h, _ := testHandler(t, &config.Config{Listen: "127.0.0.1:8080"})
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Absolute-form target naming localhost, Host header naming the attacker:
	// RFC 9112 says the target wins, and Go does the same.
	fmt.Fprint(conn, "GET http://localhost/health HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("absolute-form localhost: %d", resp.StatusCode)
	}
	conn2, _ := net.Dial("tcp", srv.Listener.Addr().String())
	defer conn2.Close()
	fmt.Fprint(conn2, "GET http://attacker.example/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("absolute-form attacker: %d", resp2.StatusCode)
	}
}

func TestOriginRejectReason(t *testing.T) {
	if got := originRejectReason("https://evil.example"); !strings.HasPrefix(got, "origin_not_allowed: ") || !strings.Contains(got, `"https://evil.example"`) {
		t.Errorf("reason = %q", got)
	}
	if got := originRejectReason(""); !strings.HasPrefix(got, "origin_not_allowed: ") {
		t.Errorf("empty reason = %q", got)
	}
	if got := originRejectReason(strings.Repeat("a", 5000)); len(got) > 300 {
		t.Errorf("reason not capped: %d bytes", len(got))
	}
}

func TestOAuthMetadataRouteIsGuarded(t *testing.T) {
	cfg := &config.Config{
		Listen: "127.0.0.1:8080",
		Auth:   &config.AuthConfig{Enabled: true, Type: "oauth", OAuth: &config.OAuthConfig{Resource: "https://gw.example.com"}},
		CORS:   &config.CORSConfig{Enabled: true, AllowedOrigins: []string{"https://app.example.com"}},
	}
	h, _ := testHandler(t, cfg)
	path := "/.well-known/oauth-protected-resource"
	if w := get(h, path, "localhost", nil); w.Code != http.StatusOK {
		t.Fatalf("good host: %d %s", w.Code, w.Body.String())
	}
	if w := get(h, path, "attacker.example", nil); w.Code != http.StatusForbidden {
		t.Fatalf("bad host: %d", w.Code)
	}
	if w := get(h, path, "localhost", map[string]string{"Origin": "https://evil.example"}); w.Code != http.StatusForbidden {
		t.Fatalf("bad origin: %d", w.Code)
	}
}

func TestOAuthDiscoveryCORS(t *testing.T) {
	const origin = "https://app.example.com"
	const metadataPath = "/.well-known/oauth-protected-resource"
	for _, tc := range []struct {
		name       string
		cors       *config.CORSConfig
		wantOrigin string
	}{
		{"explicit origin", &config.CORSConfig{Enabled: true, AllowedOrigins: []string{origin}}, origin},
		{"default config", nil, "*"},
		{"disabled config", &config.CORSConfig{Enabled: false}, "*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Listen: "127.0.0.1:8080",
				Auth:   &config.AuthConfig{Enabled: true, Type: "oauth", OAuth: &config.OAuthConfig{Resource: "https://gw.example.com"}},
				CORS:   tc.cors,
			}
			h, _ := testHandler(t, cfg)
			t.Run("metadata GET without credentials", func(t *testing.T) {
				w := get(h, metadataPath, "localhost", map[string]string{"Origin": origin})
				if w.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200", w.Code)
				}
				if got := w.Header().Get("Access-Control-Allow-Origin"); got != tc.wantOrigin {
					t.Errorf("Allow-Origin = %q, want %q", got, tc.wantOrigin)
				}
				if !strings.Contains(w.Body.String(), `"resource":"https://gw.example.com"`) {
					t.Errorf("missing resource metadata: %s", w.Body.String())
				}
			})
			t.Run("metadata preflight", func(t *testing.T) {
				r := httptest.NewRequest(http.MethodOptions, metadataPath, nil)
				r.Host = "localhost"
				r.Header.Set("Origin", origin)
				r.Header.Set("Access-Control-Request-Method", "GET")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusNoContent {
					t.Fatalf("status = %d, want 204", w.Code)
				}
				if got := w.Header().Get("Access-Control-Allow-Origin"); got != tc.wantOrigin {
					t.Errorf("Allow-Origin = %q, want %q", got, tc.wantOrigin)
				}
				if got := w.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "GET") {
					t.Errorf("GET not allowed: %q", got)
				}
				if w.Body.Len() != 0 {
					t.Error("preflight must not return the metadata document")
				}
			})
			t.Run("401 exposes OAuth challenge", func(t *testing.T) {
				w := get(h, "/mcp/demo", "localhost", map[string]string{"Origin": origin})
				if w.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", w.Code)
				}
				if w.Header().Get("WWW-Authenticate") == "" {
					t.Error("missing OAuth challenge")
				}
				if got := w.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(got, "WWW-Authenticate") {
					t.Errorf("OAuth challenge not exposed: %q", got)
				}
			})
			t.Run("operational endpoints have no CORS headers", func(t *testing.T) {
				for _, path := range []string{"/health", "/servers", "/metrics"} {
					w := get(h, path, "localhost", map[string]string{"Origin": origin})
					if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
						t.Errorf("%s unexpectedly allows CORS: %q", path, got)
					}
				}
			})
		})
	}
}

func TestOAuthMetadataRefusedOriginIsAudited(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			cfg := &config.Config{
				Listen: "127.0.0.1:8080",
				Auth: &config.AuthConfig{Enabled: true, Type: "oauth",
					OAuth: &config.OAuthConfig{Resource: "https://gw.example.com"}},
				CORS:  &config.CORSConfig{Enabled: true, AllowedOrigins: []string{"https://app.example.com"}},
				Audit: &config.AuditConfig{Enabled: true, Output: "file", Path: path},
			}
			h, _ := testHandler(t, cfg)
			const origin = "https://evil.example"
			r := httptest.NewRequest(method, "/.well-known/oauth-protected-resource", nil)
			r.Host = "localhost"
			r.Header.Set("Origin", origin)
			if method == http.MethodOptions {
				r.Header.Set("Access-Control-Request-Method", "GET")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", w.Code)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				`"allowed":false`,
				`"status_code":403`,
				`"method":"` + method + `"`,
				`"reason":"origin_not_allowed: `,
				origin,
			} {
				if !strings.Contains(string(data), want) {
					t.Errorf("want audit log to contain %q, got %s", want, data)
				}
			}
		})
	}
}

func TestRefusalAuditClientIP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trusted []string
		remote  string
		want    string
	}{
		{"port stripped", nil, "203.0.113.7:51244", "203.0.113.7"},
		{"forged header ignored", nil, "203.0.113.7:1", "203.0.113.7"},
		{"trusted proxy", []string{"10.0.0.0/8"}, "10.0.0.5:1", "198.51.100.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			cfg := &config.Config{Listen: "127.0.0.1:8080", TrustedProxies: tc.trusted,
				Audit: &config.AuditConfig{Enabled: true, Output: "file", Path: path}}
			h, al := buildHandler(cfg, metrics.New(), integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), nil)
			r := httptest.NewRequest(http.MethodGet, "/health", nil)
			r.Host = "attacker.example"
			r.RemoteAddr = tc.remote
			r.Header.Set("X-Forwarded-For", "198.51.100.9")
			h.ServeHTTP(httptest.NewRecorder(), r)
			_ = al.Close()
			data, _ := os.ReadFile(path)
			if !strings.Contains(string(data), `"client_ip":"`+tc.want+`"`) {
				t.Errorf("want client_ip %q, got %s", tc.want, data)
			}
		})
	}
}

// The cors block of the config reaches the CORS middleware on /mcp/: lists and
// max_age the operator set are used as is, and lists left out get the
// defaults (#178).
func TestCORSConfigReachesMiddleware(t *testing.T) {
	const origin = "https://app.example.com"
	preflight := func(t *testing.T, c *config.CORSConfig) http.Header {
		t.Helper()
		h, _ := testHandler(t, &config.Config{Listen: ":8080", CORS: c})
		r := httptest.NewRequest(http.MethodOptions, "/mcp/demo", nil)
		r.Host = "gw"
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("preflight status = %d, body %s", w.Code, w.Body.String())
		}
		return w.Header()
	}
	const (
		defMethods = "GET, POST, DELETE, OPTIONS"
		defHeaders = "Content-Type, Authorization, X-API-Key, X-Request-ID, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID"
	)
	tests := []struct {
		name                                             string
		cors                                             *config.CORSConfig
		wantOrigin, wantMethods, wantHeaders, wantMaxAge string
	}{
		{
			name:        "only origins set",
			cors:        &config.CORSConfig{Enabled: true, AllowedOrigins: []string{origin}},
			wantOrigin:  origin,
			wantMethods: defMethods, wantHeaders: defHeaders, wantMaxAge: "86400",
		},
		{
			name: "everything set",
			cors: &config.CORSConfig{
				Enabled:        true,
				AllowedOrigins: []string{origin},
				AllowedMethods: []string{"POST", "OPTIONS"},
				AllowedHeaders: []string{"Content-Type", "X-Custom"},
				MaxAge:         "600",
			},
			wantOrigin:  origin,
			wantMethods: "POST, OPTIONS", wantHeaders: "Content-Type, X-Custom", wantMaxAge: "600",
		},
		{
			name:        "no cors block",
			cors:        nil,
			wantOrigin:  "*",
			wantMethods: defMethods, wantHeaders: defHeaders, wantMaxAge: "86400",
		},
		{
			name: "disabled block is ignored",
			cors: &config.CORSConfig{
				AllowedOrigins: []string{"https://other.example"},
				AllowedMethods: []string{"POST"},
				AllowedHeaders: []string{"X-Custom"},
				MaxAge:         "600",
			},
			wantOrigin:  "*",
			wantMethods: defMethods, wantHeaders: defHeaders, wantMaxAge: "86400",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := preflight(t, tt.cors)
			for name, want := range map[string]string{
				"Access-Control-Allow-Origin":   tt.wantOrigin,
				"Access-Control-Allow-Methods":  tt.wantMethods,
				"Access-Control-Allow-Headers":  tt.wantHeaders,
				"Access-Control-Max-Age":        tt.wantMaxAge,
				"Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
			} {
				if got := h.Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func opsCfg(t *testing.T, requireAuth bool, auth *config.AuthConfig) *config.Config {
	t.Helper()
	// A reachable backend keeps /health at 200.
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(be.Close)
	return &config.Config{
		Listen:  "127.0.0.1:8080",
		Servers: []config.ServerConfig{{Name: "real", URL: be.URL, Transport: "http"}},
		Auth:    auth,
		Ops:     &config.OpsConfig{RequireAuth: requireAuth},
	}
}

func bearerAuth() *config.AuthConfig {
	return &config.AuthConfig{Enabled: true, Type: "bearer", Token: "ops-" + "secret"}
}

func req(h http.Handler, method, path string, hdr map[string]string) int {
	r := httptest.NewRequest(method, path, nil)
	r.Host = "localhost:8080"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

var opsPaths = []string{"/health", "/servers", "/metrics"}

func TestOpsOpenByDefaultEvenWithAuth(t *testing.T) {
	h, _ := testHandler(t, opsCfg(t, false, bearerAuth()))
	for _, p := range opsPaths {
		if c := req(h, http.MethodGet, p, nil); c != http.StatusOK {
			t.Errorf("%s with require_auth off: %d, want 200", p, c)
		}
	}
	// /mcp/ still needs the token.
	if c := req(h, http.MethodPost, "/mcp/real", nil); c != http.StatusUnauthorized {
		t.Errorf("/mcp/real without token: %d", c)
	}
}

func TestOpsRequireAuthBearer(t *testing.T) {
	h, _ := testHandler(t, opsCfg(t, true, bearerAuth()))
	good := map[string]string{"Authorization": "Bearer ops-secret"}
	bad := map[string]string{"Authorization": "Bearer wrong"}
	for _, p := range opsPaths {
		for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost} {
			if c := req(h, m, p, nil); c != http.StatusUnauthorized {
				t.Errorf("%s %s without creds: %d, want 401", m, p, c)
			}
		}
		if c := req(h, http.MethodGet, p, bad); c != http.StatusUnauthorized {
			t.Errorf("%s with wrong token: %d, want 401", p, c)
		}
		if c := req(h, http.MethodGet, p, good); c != http.StatusOK {
			t.Errorf("%s with token: %d, want 200", p, c)
		}
	}
}

func TestOpsRequireAuthAPIKey(t *testing.T) {
	a := &config.AuthConfig{Enabled: true, Type: "api_key", Token: "key-" + "secret"}
	h, _ := testHandler(t, opsCfg(t, true, a))
	for _, p := range opsPaths {
		if c := req(h, http.MethodGet, p, nil); c != http.StatusUnauthorized {
			t.Errorf("%s without key: %d", p, c)
		}
		if c := req(h, http.MethodGet, p, map[string]string{"X-API-Key": "key-secret"}); c != http.StatusOK {
			t.Errorf("%s with key: %d", p, c)
		}
	}
}

func TestOpsRequireAuthOAuthKeepsMetadataOpen(t *testing.T) {
	a := &config.AuthConfig{Enabled: true, Type: "oauth", OAuth: &config.OAuthConfig{
		Resource: "https://gw.example.com/mcp", Issuer: "https://auth.example.com", JWKSURI: "https://auth.example.com/jwks",
		AuthorizationServers: []string{"https://auth.example.com"},
	}}
	h, _ := testHandler(t, opsCfg(t, true, a))
	for _, p := range opsPaths {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.Host = "localhost:8080"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s without token: %d, challenge %q", p, w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if c := req(h, http.MethodGet, p, map[string]string{"Authorization": "Bearer not-a-jwt"}); c != http.StatusUnauthorized {
			t.Errorf("%s with junk token: %d", p, c)
		}
	}
	if c := req(h, http.MethodGet, "/.well-known/oauth-protected-resource", nil); c != http.StatusOK {
		t.Errorf("protected resource metadata: %d, want 200 without credentials", c)
	}
}

func TestOpsRequireAuthPathTricks(t *testing.T) {
	h, _ := testHandler(t, opsCfg(t, true, bearerAuth()))
	// Paths the mux does not route to an ops handler must not return data;
	// the ones it cleans or redirects must not skip auth.
	for _, p := range []string{"/metrics/", "//metrics", "/metrics/../health", "/Metrics", "/health/", "/./servers", "/metrics%2f"} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.Host = "localhost:8080"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusOK || strings.Contains(w.Body.String(), "mcpx_") || strings.Contains(w.Body.String(), "real") {
			t.Errorf("%s leaked data without credentials: %d %s", p, w.Code, w.Body.String())
		}
	}
}

func TestOpsRequireAuthNamedClientsAndFailureCount(t *testing.T) {
	a := &config.AuthConfig{Enabled: true, Type: "bearer", Clients: []config.ClientCredential{{Name: "prom", Token: "prom-" + "secret"}}}
	h, mc := testHandler(t, opsCfg(t, true, a))
	if c := req(h, http.MethodGet, "/metrics", map[string]string{"Authorization": "Bearer prom-secret"}); c != http.StatusOK {
		t.Fatalf("named client: %d", c)
	}
	req(h, http.MethodGet, "/metrics", nil)
	req(h, http.MethodGet, "/servers", map[string]string{"Authorization": "Bearer nope"})
	w := httptest.NewRecorder()
	mc.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(w.Body.String(), "mcpx_auth_failures_total 2") {
		t.Errorf("auth failures on ops routes not counted:\n%s", w.Body.String())
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

const authTypeRequired = `auth.type is required when auth.enabled is true ("bearer", "api_key", "oauth" or "none")`

const authTestBase = "listen: 127.0.0.1:8080\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n"

func mcpStatus(h http.Handler, hdr map[string]string) int {
	r := httptest.NewRequest(http.MethodPost, "/mcp/a", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// The gateway must not start from a config that turns auth on without
// saying which kind (#189): main exits when config.Load fails.
func TestAuthEnabledWithoutTypeFailsToLoad(t *testing.T) {
	for name, block := range map[string]string{
		"no type":    "auth:\n  enabled: true\n  token: secret\n",
		"empty type": "auth:\n  enabled: true\n  type: \"\"\n  token: secret\n",
		"only flag":  "auth:\n  enabled: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcpx.yaml")
			writeConfig(t, path, authTestBase+block)
			_, err := config.Load(path)
			if err == nil {
				t.Fatal("config loaded; want an error")
			}
			if !strings.Contains(err.Error(), authTypeRequired) {
				t.Fatalf("error = %q, want it to contain %q", err, authTypeRequired)
			}
		})
	}
}

// A reload to "enabled, no type" is rejected and the previous handler keeps
// asking for credentials.
func TestReloadRejectsAuthEnabledWithoutType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, authTestBase+"auth:\n  enabled: true\n  type: bearer\n  token: secret\n")
	initial, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, initial)
	if got := mcpStatus(rl.handler, nil); got != http.StatusUnauthorized {
		t.Fatalf("before reload, no credentials: %d, want 401", got)
	}

	for name, block := range map[string]string{
		"no type":    "auth:\n  enabled: true\n  token: secret\n",
		"empty type": "auth:\n  enabled: true\n  type: \"\"\n  token: secret\n",
	} {
		writeConfig(t, path, authTestBase+block)
		err := rl.loadAndApply(path)
		if err == nil {
			t.Fatalf("%s: reload was applied; want it rejected", name)
		}
		if !strings.Contains(err.Error(), authTypeRequired) {
			t.Fatalf("%s: error = %q, want it to contain %q", name, err, authTypeRequired)
		}
		if got := mcpStatus(rl.handler, nil); got != http.StatusUnauthorized {
			t.Fatalf("%s: after rejected reload, no credentials: %d, want 401", name, got)
		}
		if got := mcpStatus(rl.handler, map[string]string{"Authorization": "Bearer wrong"}); got != http.StatusUnauthorized {
			t.Fatalf("%s: after rejected reload, wrong token: %d, want 401", name, got)
		}
	}
}

// buildHandler given an enabled auth block with a type it does not know
// (validation bypassed) must refuse requests, not serve them open.
func TestBuildHandlerUnknownAuthTypeFailsClosed(t *testing.T) {
	for _, typ := range []string{"", "bearer-token"} {
		cfg := opsCfg(t, false, &config.AuthConfig{Enabled: true, Type: typ, Token: "secret"})
		h, _ := testHandler(t, cfg)
		for _, hdr := range []map[string]string{nil, {"Authorization": "Bearer secret"}} {
			r := httptest.NewRequest(http.MethodPost, "/mcp/real", strings.NewReader(`{}`))
			r.Host = "127.0.0.1:8080"
			for k, v := range hdr {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("type %q, headers %v: %d, want 401", typ, hdr, w.Code)
			}
		}
	}
}

// type "none" means auth is off, so the DNS-rebinding warning still applies.
func TestRebindingWarningTreatsTypeNoneAsAuthOff(t *testing.T) {
	none := &config.AuthConfig{Enabled: true, Type: "none"}
	bearer := &config.AuthConfig{Enabled: true, Type: "bearer", Token: "t"}
	tests := []struct {
		name string
		cfg  config.Config
		warn bool
	}{
		{"all interfaces, none", config.Config{Listen: ":8080", Auth: none}, true},
		{"loopback hosts *, none", config.Config{Listen: "127.0.0.1:8080", AllowedHosts: []string{"*"}, Auth: none}, true},
		{"loopback default host check, none", config.Config{Listen: "127.0.0.1:8080", Auth: none}, false},
		{"all interfaces, bearer", config.Config{Listen: ":8080", Auth: bearer}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rebindingWarning(&tt.cfg); (got != "") != tt.warn {
				t.Fatalf("warning = %q, want warn=%v", got, tt.warn)
			}
		})
	}
}

func TestAuthOn(t *testing.T) {
	tests := []struct {
		name string
		auth *config.AuthConfig
		want bool
	}{
		{"no block", nil, false},
		{"disabled", &config.AuthConfig{Type: "bearer", Token: "t"}, false},
		{"enabled none", &config.AuthConfig{Enabled: true, Type: "none"}, false},
		{"enabled bearer", &config.AuthConfig{Enabled: true, Type: "bearer", Token: "t"}, true},
		{"enabled api_key", &config.AuthConfig{Enabled: true, Type: "api_key", Token: "t"}, true},
		{"enabled oauth", &config.AuthConfig{Enabled: true, Type: "oauth"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := authOn(&config.Config{Auth: tt.auth}); got != tt.want {
				t.Fatalf("authOn = %v, want %v", got, tt.want)
			}
		})
	}
}

// A disabled auth block that sets credentials or a type is ignored; the
// operator gets a warning that names what was set, never the values.
func TestAuthIgnoredWarning(t *testing.T) {
	tests := []struct {
		name  string
		auth  *config.AuthConfig
		names []string // nil: no warning
	}{
		{"no block", nil, nil},
		{"disabled, empty", &config.AuthConfig{}, nil},
		{"enabled bearer", &config.AuthConfig{Enabled: true, Type: "bearer", Token: "t"}, nil},
		{"enabled none", &config.AuthConfig{Enabled: true, Type: "none"}, nil},
		{"disabled none", &config.AuthConfig{Type: "none"}, nil},
		{"disabled, type", &config.AuthConfig{Type: "bearer"}, []string{"type"}},
		{"disabled, token", &config.AuthConfig{Token: "hunter2-value"}, []string{"token"}},
		{"disabled, clients", &config.AuthConfig{Clients: []config.ClientCredential{{Name: "ci", Token: "hunter2-value"}}}, []string{"clients"}},
		{"disabled, header", &config.AuthConfig{Header: "X-Key"}, []string{"header"}},
		{"disabled, oauth", &config.AuthConfig{OAuth: &config.OAuthConfig{Resource: "https://gw.example.com"}}, []string{"oauth"}},
		{"disabled, parked block", &config.AuthConfig{Type: "bearer", Token: "hunter2-value"}, []string{"type", "token"}},
		// type "none" is auth off too: credentials next to it are ignored.
		{"disabled none, token", &config.AuthConfig{Type: "none", Token: "hunter2-value"}, []string{"token"}},
		{"enabled none, token", &config.AuthConfig{Enabled: true, Type: "none", Token: "hunter2-value"}, []string{"token"}},
		{"enabled none, clients", &config.AuthConfig{Enabled: true, Type: "none", Clients: []config.ClientCredential{{Name: "ci", Token: "hunter2-value"}}}, []string{"clients"}},
		{"enabled none, header", &config.AuthConfig{Enabled: true, Type: "none", Header: "X-Key"}, []string{"header"}},
		{"enabled none, oauth", &config.AuthConfig{Enabled: true, Type: "none", OAuth: &config.OAuthConfig{Resource: "https://gw.example.com"}}, []string{"oauth"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := authIgnoredWarning(&config.Config{Auth: tt.auth})
			if tt.names == nil {
				if got != "" {
					t.Fatalf("warning = %q, want none", got)
				}
				return
			}
			// The warning says why auth is off: enabled is not true,
			// type is "none", or both.
			if !tt.auth.Enabled && !strings.Contains(got, "auth.enabled is not true") {
				t.Fatalf("warning does not mention auth.enabled: %q", got)
			}
			if tt.auth.Enabled && strings.Contains(got, "auth.enabled is not true") {
				t.Fatalf("warning blames auth.enabled, which is true: %q", got)
			}
			if tt.auth.Type == "none" {
				if !strings.Contains(got, `auth.type is "none"`) {
					t.Fatalf("warning does not mention auth.type none: %q", got)
				}
				if strings.Contains(got, "sets type") {
					t.Fatalf("warning lists type none as an ignored key: %q", got)
				}
			}
			for _, n := range tt.names {
				if !strings.Contains(got, "sets "+n) && !strings.Contains(got, ", "+n) {
					t.Errorf("warning does not name %q: %q", n, got)
				}
			}
			if strings.Contains(got, "hunter2") || strings.Contains(got, "X-Key") {
				t.Errorf("warning leaks a configured value: %q", got)
			}
		})
	}
}

// A parked, disabled auth block still loads (it only warns).
func TestDisabledAuthBlockStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, authTestBase+"auth:\n  enabled: false\n  type: bearer\n  token: secret\n")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("parked auth block was rejected: %v", err)
	}
	if authIgnoredWarning(cfg) == "" {
		t.Fatal("no warning for a disabled auth block that sets type and token")
	}
	h, _ := testHandler(t, cfg)
	if got := mcpStatus(h, nil); got == http.StatusUnauthorized {
		t.Fatal("disabled auth block asked for credentials")
	}
}

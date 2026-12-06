package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// TestAuditClientIP covers both audit paths: a normal request and a request
// refused for size (a different code path that writes its own entry).
func TestAuditClientIP(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer up.Close()

	tests := []struct {
		name    string
		trusted []string
		remote  string
		xff     string
		want    string
	}{
		{"no proxy, port stripped", nil, "203.0.113.7:51244", "", "203.0.113.7"},
		{"no proxy, v6", nil, "[2001:db8::1]:443", "", "2001:db8::1"},
		{"forged header, no trusted_proxies", nil, "203.0.113.7:1", "198.51.100.9", "203.0.113.7"},
		{"forged header, untrusted peer", []string{"10.0.0.0/8"}, "203.0.113.7:1", "198.51.100.9", "203.0.113.7"},
		{"trusted proxy chain", []string{"10.0.0.0/8"}, "10.0.0.5:1", "9.9.9.9, 198.51.100.9, 10.1.1.1", "198.51.100.9"},
	}
	for _, tc := range tests {
		for _, big := range []bool{false, true} {
			name := tc.name
			body := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
			if big {
				name += "/too large"
				body = `{"jsonrpc":"2.0","id":1,"method":"ping","x":"` + strings.Repeat("a", 2000) + `"}`
			}
			t.Run(name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "audit.log")
				cfg := &config.Config{
					Servers:        []config.ServerConfig{{Name: "up", URL: up.URL, Transport: "http"}},
					TrustedProxies: tc.trusted,
					Limits:         &config.LimitsConfig{MaxRequestBytes: 1000},
				}
				al, err := audit.New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
				if err != nil {
					t.Fatal(err)
				}
				gw, err := proxy.New(cfg, policy.New(cfg.Servers, cfg.Clients), al, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), metrics.New(), nil)
				if err != nil {
					t.Fatal(err)
				}
				var h http.Handler = gw
				if big {
					h = gw.LimitRequestBody(gw)
				}
				req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(body))
				req.RemoteAddr = tc.remote
				if tc.xff != "" {
					req.Header.Set("X-Forwarded-For", tc.xff)
				}
				h.ServeHTTP(httptest.NewRecorder(), req)
				_ = al.Close()
				data, _ := os.ReadFile(path)
				if !strings.Contains(string(data), `"client_ip":"`+tc.want+`"`) {
					t.Errorf("want client_ip %q in audit entry, got %s", tc.want, data)
				}
			})
		}
	}
}

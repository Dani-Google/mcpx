package main

import (
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func TestOpenOriginWarning(t *testing.T) {
	authOn := &config.AuthConfig{Enabled: true}
	corsList := &config.CORSConfig{Enabled: true, AllowedOrigins: []string{"https://app.example.com"}}
	corsStar := &config.CORSConfig{Enabled: true, AllowedOrigins: []string{"*"}}
	tests := []struct {
		name string
		cfg  config.Config
		warn bool
	}{
		{"loopback, no cors, no auth", config.Config{Listen: "127.0.0.1:8080"}, true},
		{"localhost name", config.Config{Listen: "localhost:8080"}, true},
		{"ipv6 loopback", config.Config{Listen: "[::1]:8080"}, true},
		{"loopback, star list, no auth", config.Config{Listen: "127.0.0.1:8080", CORS: corsStar}, true},
		{"loopback, explicit list", config.Config{Listen: "127.0.0.1:8080", CORS: corsList}, false},
		{"loopback, auth on", config.Config{Listen: "127.0.0.1:8080", Auth: authOn}, false},
		{"all interfaces", config.Config{Listen: ":8080"}, false},
		{"public address", config.Config{Listen: "10.0.0.5:8080"}, false},
		{"unparsable", config.Config{Listen: "nonsense"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := openOriginWarning(&tt.cfg)
			if (got != "") != tt.warn {
				t.Fatalf("warning = %q, want warn=%v", got, tt.warn)
			}
		})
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

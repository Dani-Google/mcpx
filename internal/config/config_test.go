package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadValidConfig(t *testing.T) {
	yaml := `
listen: ":9090"
servers:
  - name: test
    url: http://localhost:3001
    policy:
      allow_tools:
        - read_file
auth:
  enabled: true
  type: bearer
  token: "test-token"
rate_limit:
  enabled: true
  rps: 50
  burst: 10
`
	cfg := loadFromString(t, yaml)

	if cfg.Listen != ":9090" {
		t.Errorf("expected :9090, got %s", cfg.Listen)
	}
	if len(cfg.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(cfg.Servers))
	}
	if cfg.Servers[0].Name != "test" {
		t.Errorf("expected server name 'test', got %s", cfg.Servers[0].Name)
	}
	if cfg.Servers[0].Transport != "http" {
		t.Errorf("expected default transport 'http', got %s", cfg.Servers[0].Transport)
	}
}

func TestDefaultListen(t *testing.T) {
	yaml := `
servers:
  - name: test
    url: http://localhost:3001
`
	cfg := loadFromString(t, yaml)

	if cfg.Listen != ":8080" {
		t.Errorf("expected default :8080, got %s", cfg.Listen)
	}
}

func TestValidateServerNameRequired(t *testing.T) {
	yaml := `
servers:
  - url: http://localhost:3001
`
	_, err := loadFromStringErr(yaml)
	if err == nil {
		t.Error("expected error for missing server name")
	}
}

func TestValidateServerURLRequired(t *testing.T) {
	yaml := `
servers:
  - name: test
`
	_, err := loadFromStringErr(yaml)
	if err == nil {
		t.Error("expected error for missing server URL")
	}
}

func TestValidateTransport(t *testing.T) {
	tests := []struct {
		transport string
		wantErr   bool
	}{
		{"", false},
		{"http", false},
		{"sse", false},
		{"websocket", true},
		{"stdio", true}, // url is set below, which stdio forbids
	}
	for _, tt := range tests {
		yaml := `
servers:
  - name: test
    url: http://localhost:3001
    transport: "` + tt.transport + `"
`
		_, err := loadFromStringErr(yaml)
		if (err != nil) != tt.wantErr {
			t.Errorf("transport %q: err = %v, wantErr %v", tt.transport, err, tt.wantErr)
		}
	}
}

func TestValidateStdioTransport(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "valid stdio server",
			yaml: `
servers:
  - name: fs
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/data"]
    env:
      LOG_LEVEL: debug
    request_timeout: 45s
`,
		},
		{
			name: "stdio requires command",
			yaml: `
servers:
  - name: fs
    transport: stdio
`,
			wantErr: "command is required",
		},
		{
			name: "stdio forbids url",
			yaml: `
servers:
  - name: fs
    transport: stdio
    command: npx
    url: http://localhost:3001
`,
			wantErr: "url must not be set",
		},
		{
			name: "http forbids command",
			yaml: `
servers:
  - name: web
    url: http://localhost:3001
    command: npx
`,
			wantErr: "command is only valid",
		},
		{
			name: "clean env with allowlist",
			yaml: `
servers:
  - name: fs
    transport: stdio
    command: npx
    inherit_env: false
    env_allow: [LANG, HTTPS_PROXY]
`,
		},
		{
			name: "env_allow needs inherit_env false",
			yaml: `
servers:
  - name: fs
    transport: stdio
    command: npx
    env_allow: [LANG]
`,
			wantErr: "env_allow has no effect",
		},
		{
			name: "env_allow rejects bad name",
			yaml: `
servers:
  - name: fs
    transport: stdio
    command: npx
    inherit_env: false
    env_allow: ["A=B"]
`,
			wantErr: "env_allow: invalid name",
		},
		{
			name: "http forbids inherit_env",
			yaml: `
servers:
  - name: web
    url: http://localhost:3001
    inherit_env: false
`,
			wantErr: "inherit_env and env_allow are only valid",
		},
		{
			name: "negative request_timeout rejected",
			yaml: `
servers:
  - name: fs
    transport: stdio
    command: npx
    request_timeout: -5s
`,
			wantErr: "request_timeout must not be negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromStringErr(tt.yaml)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateToolRules(t *testing.T) {
	valid := `
servers:
  - name: fs
    url: http://localhost:3001
    policy:
      tool_rules:
        read_file:
          args:
            path: { prefix: "/data/" }
            tag: { regex: "^[a-z]+$", required: true }
`
	cfg, err := loadFromStringErr(valid)
	if err != nil {
		t.Fatalf("valid tool_rules rejected: %v", err)
	}
	ar := cfg.Servers[0].Policy.ToolRules["read_file"].Args["path"]
	if ar.Prefix != "/data/" {
		t.Errorf("prefix = %q, want /data/", ar.Prefix)
	}

	badRegex := `
servers:
  - name: fs
    url: http://localhost:3001
    policy:
      tool_rules:
        read_file:
          args:
            path: { regex: "([" }
`
	if _, err := loadFromStringErr(badRegex); err == nil {
		t.Error("expected error for invalid regex in tool_rules")
	}

	emptyRule := `
servers:
  - name: fs
    url: http://localhost:3001
    policy:
      tool_rules:
        read_file:
          args:
            path: {}
`
	if _, err := loadFromStringErr(emptyRule); err == nil {
		t.Error("expected error for arg rule with no constraints")
	}

	typoKey := `
servers:
  - name: fs
    url: http://localhost:3001
    policy:
      tool_rules:
        read_file:
          args:
            path: { prefx: "/data/" }
`
	if _, err := loadFromStringErr(typoKey); err == nil {
		t.Error("expected misspelled constraint key to be rejected (rule is empty)")
	}
}

func TestValidateAuthType(t *testing.T) {
	yaml := `
servers:
  - name: test
    url: http://localhost:3001
auth:
  enabled: true
  type: "invalid"
`
	_, err := loadFromStringErr(yaml)
	if err == nil {
		t.Error("expected error for invalid auth type")
	}
}

func TestValidateBearerTokenRequired(t *testing.T) {
	yaml := `
servers:
  - name: test
    url: http://localhost:3001
auth:
  enabled: true
  type: bearer
`
	_, err := loadFromStringErr(yaml)
	if err == nil {
		t.Error("expected error for missing bearer token")
	}
}

func TestValidateAuthClients(t *testing.T) {
	clientsOnly := `
servers:
  - name: test
    url: http://localhost:3001
auth:
  enabled: true
  type: bearer
  clients:
    - { name: ci-bot, token: tok-ci }
    - { name: analyst, token: tok-an }
`
	cfg, err := loadFromStringErr(clientsOnly)
	if err != nil {
		t.Fatalf("bearer with clients (no token) should be valid: %v", err)
	}
	if len(cfg.Auth.Clients) != 2 || cfg.Auth.Clients[0].Name != "ci-bot" {
		t.Errorf("clients not parsed: %+v", cfg.Auth.Clients)
	}

	dup := `
servers:
  - name: test
    url: http://localhost:3001
auth:
  enabled: true
  type: bearer
  clients:
    - { name: ci-bot, token: a }
    - { name: ci-bot, token: b }
`
	if _, err := loadFromStringErr(dup); err == nil {
		t.Error("expected duplicate client names to be rejected")
	}

	missingToken := `
servers:
  - name: test
    url: http://localhost:3001
auth:
  enabled: true
  type: api_key
  clients:
    - { name: ci-bot }
`
	if _, err := loadFromStringErr(missingToken); err == nil {
		t.Error("expected credential without token to be rejected")
	}
}

func TestValidateClientPolicies(t *testing.T) {
	valid := `
servers:
  - name: fs
    url: http://localhost:3001
clients:
  ci-bot:
    servers:
      fs:
        allow_tools: [read_file]
        tool_rules:
          read_file:
            args:
              path: { prefix: "/ci/" }
`
	cfg, err := loadFromStringErr(valid)
	if err != nil {
		t.Fatalf("valid clients section rejected: %v", err)
	}
	if cfg.Clients["ci-bot"].Servers["fs"].AllowTools[0] != "read_file" {
		t.Errorf("client policy not parsed: %+v", cfg.Clients)
	}

	badRule := `
servers:
  - name: fs
    url: http://localhost:3001
clients:
  ci-bot:
    servers:
      fs:
        tool_rules:
          read_file:
            args:
              path: { regex: "([" }
`
	if _, err := loadFromStringErr(badRule); err == nil {
		t.Error("expected invalid regex in client policy to be rejected")
	}
}

func TestValidateCircuitBreaker(t *testing.T) {
	valid := `
servers:
  - name: test
    url: http://localhost:3001
circuit_breaker:
  enabled: true
  failure_threshold: 5
  cooldown: 30s
  half_open_max: 1
`
	cfg, err := loadFromStringErr(valid)
	if err != nil {
		t.Fatalf("valid circuit_breaker rejected: %v", err)
	}
	if d := time.Duration(cfg.CircuitBreaker.Cooldown); d != 30*time.Second {
		t.Errorf("cooldown = %v, want 30s", d)
	}

	badDuration := `
servers:
  - name: test
    url: http://localhost:3001
circuit_breaker:
  enabled: true
  cooldown: thirty
`
	if _, err := loadFromStringErr(badDuration); err == nil {
		t.Error("expected invalid duration string to be rejected")
	}

	negative := `
servers:
  - name: test
    url: http://localhost:3001
circuit_breaker:
  enabled: true
  failure_threshold: -1
`
	if _, err := loadFromStringErr(negative); err == nil {
		t.Error("expected negative failure_threshold to be rejected")
	}
}

func TestValidateCache(t *testing.T) {
	valid := `
servers:
  - name: test
    url: http://localhost:3001
    cache:
      tools:
        search_docs:
          ttl: 5m
        get_page: {}
cache:
  enabled: true
  max_entries: 500
  default_ttl: 30s
  max_body_bytes: 65536
  purge_on_reload: true
`
	cfg, err := loadFromStringErr(valid)
	if err != nil {
		t.Fatalf("valid cache config rejected: %v", err)
	}
	if !cfg.Cache.Enabled || cfg.Cache.MaxEntries != 500 || cfg.Cache.MaxBodyBytes != 65536 {
		t.Errorf("cache config not parsed: %+v", cfg.Cache)
	}
	if !cfg.Cache.PurgeOnReload {
		t.Error("purge_on_reload not parsed")
	}
	if d := time.Duration(cfg.Cache.DefaultTTL); d != 30*time.Second {
		t.Errorf("default_ttl = %v, want 30s", d)
	}
	tools := cfg.Servers[0].Cache.Tools
	if len(tools) != 2 {
		t.Fatalf("expected 2 cached tools, got %d", len(tools))
	}
	if d := time.Duration(tools["search_docs"].TTL); d != 5*time.Minute {
		t.Errorf("search_docs ttl = %v, want 5m", d)
	}
	if d := time.Duration(tools["get_page"].TTL); d != 0 {
		t.Errorf("get_page ttl = %v, want 0 (falls back to default_ttl)", d)
	}

	invalid := map[string]string{
		"negative max_entries": `
servers:
  - name: test
    url: http://localhost:3001
cache:
  enabled: true
  max_entries: -1
`,
		"negative max_body_bytes": `
servers:
  - name: test
    url: http://localhost:3001
cache:
  enabled: true
  max_body_bytes: -1
`,
		"bad ttl duration": `
servers:
  - name: test
    url: http://localhost:3001
    cache:
      tools:
        search_docs:
          ttl: five minutes
cache:
  enabled: true
`,
	}
	for name, yaml := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := loadFromStringErr(yaml); err == nil {
				t.Errorf("expected %s to be rejected", name)
			}
		})
	}
}

func TestValidateTracing(t *testing.T) {
	valid := `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: otlp
  endpoint: localhost:4318
  service_name: gw
  sample_ratio: 0.5
`
	cfg, err := loadFromStringErr(valid)
	if err != nil {
		t.Fatalf("valid tracing rejected: %v", err)
	}
	if cfg.Tracing == nil || !cfg.Tracing.Enabled {
		t.Fatal("expected tracing enabled")
	}
	if cfg.Tracing.SampleRatio == nil || *cfg.Tracing.SampleRatio != 0.5 {
		t.Errorf("sample_ratio = %v, want 0.5", cfg.Tracing.SampleRatio)
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "otlp without endpoint",
			yaml: `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: otlp
`,
			wantErr: "tracing.endpoint is required",
		},
		{
			name: "unknown exporter",
			yaml: `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: jaeger
  endpoint: localhost:4318
`,
			wantErr: "tracing.exporter must be",
		},
		{
			name: "sample_ratio out of range",
			yaml: `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: stdout
  sample_ratio: 1.5
`,
			wantErr: "tracing.sample_ratio must be between",
		},
		{
			name: "sample_ratio below range",
			yaml: `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: stdout
  sample_ratio: -0.1
`,
			wantErr: "tracing.sample_ratio must be between",
		},
		{
			name: "sample_ratio NaN",
			yaml: `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: stdout
  sample_ratio: .nan
`,
			wantErr: "tracing.sample_ratio must be a number, not NaN",
		},
		{
			name: "sample_ratio NaN uppercase",
			yaml: `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: stdout
  sample_ratio: .NaN
`,
			wantErr: "tracing.sample_ratio must be a number, not NaN",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromStringErr(tc.yaml)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}

	// A disabled tracing block with no endpoint must not error.
	disabled := `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: false
`
	if _, err := loadFromStringErr(disabled); err != nil {
		t.Errorf("disabled tracing should be valid, got %v", err)
	}

	// stdout exporter needs no endpoint.
	stdoutOK := `
servers:
  - name: test
    url: http://localhost:3001
tracing:
  enabled: true
  exporter: stdout
`
	if _, err := loadFromStringErr(stdoutOK); err != nil {
		t.Errorf("stdout exporter without endpoint should be valid, got %v", err)
	}
}

func TestValidateRateLimitRPS(t *testing.T) {
	yaml := `
servers:
  - name: test
    url: http://localhost:3001
rate_limit:
  enabled: true
  rps: -1
  burst: 10
`
	_, err := loadFromStringErr(yaml)
	if err == nil {
		t.Error("expected error for negative RPS")
	}
}

// A rate_limit.rps of NaN or infinity passes no <= comparison, so it used to
// slip past validation; a negative tool_rps or tool_burst used to silently fall
// back to the global value. Both now fail the load, with the key named.
func TestValidateRateLimitNonFiniteAndNegativeToolValues(t *testing.T) {
	base := `
servers:
  - name: test
    url: http://localhost:3001
rate_limit:
  enabled: true
  rps: 100
  burst: 20
  per_tool: true
`
	cases := []struct {
		name    string
		rate    string
		wantErr string
	}{
		{"global rps NaN", "  rps: .nan\n", "rate_limit.rps"},
		{"global rps infinity", "  rps: .inf\n", "rate_limit.rps"},
		{"global rps negative infinity", "  rps: -.inf\n", "rate_limit.rps"},
		{"tool_rps NaN", "  tool_rps: .nan\n", "rate_limit.tool_rps"},
		{"tool_rps NaN case", "  tool_rps: .NaN\n", "rate_limit.tool_rps"},
		{"tool_rps infinity", "  tool_rps: .inf\n", "rate_limit.tool_rps"},
		{"tool_rps negative infinity", "  tool_rps: -.inf\n", "rate_limit.tool_rps"},
		{"tool_rps negative", "  tool_rps: -1\n", "rate_limit.tool_rps"},
		{"tool_burst negative", "  tool_burst: -5\n", "rate_limit.tool_burst"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The case's rate line replaces the default rps line when it
			// sets rps itself; otherwise it is added to the base.
			var yaml string
			if strings.HasPrefix(tc.rate, "  rps:") {
				yaml = strings.Replace(base, "  rps: 100\n", tc.rate, 1)
			} else {
				yaml = base + tc.rate
			}
			_, err := loadFromStringErr(yaml)
			if err == nil {
				t.Fatalf("expected error naming %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to name %q", err.Error(), tc.wantErr)
			}
		})
	}

	// 0 (or unset) tool_rps and tool_burst stay valid: they mean "use the
	// global rps and burst".
	fallback := base + "  tool_rps: 0\n  tool_burst: 0\n"
	if _, err := loadFromStringErr(fallback); err != nil {
		t.Errorf("tool_rps and tool_burst of 0 should fall back to the global values, got %v", err)
	}
	valid := base + "  tool_rps: 10\n  tool_burst: 5\n"
	cfg := loadFromString(t, valid)
	if cfg.RateLimit.ToolRPS != 10 || cfg.RateLimit.ToolBurst != 5 {
		t.Errorf("expected tool_rps 10 and tool_burst 5, got %v and %d", cfg.RateLimit.ToolRPS, cfg.RateLimit.ToolBurst)
	}
}

func TestCORSConfig(t *testing.T) {
	yaml := `
servers:
  - name: test
    url: http://localhost:3001
cors:
  enabled: true
  allowed_origins:
    - "http://localhost:3000"
    - "https://app.example.com"
  max_age: "3600"
`
	cfg := loadFromString(t, yaml)

	if cfg.CORS == nil {
		t.Fatal("expected CORS config")
	}
	if !cfg.CORS.Enabled {
		t.Error("expected CORS enabled")
	}
	if len(cfg.CORS.AllowedOrigins) != 2 {
		t.Errorf("expected 2 origins, got %d", len(cfg.CORS.AllowedOrigins))
	}
}

func TestPolicyConfig(t *testing.T) {
	yaml := `
servers:
  - name: fs
    url: http://localhost:3001
    policy:
      allow_tools: [read_file, list_directory]
      deny_tools: [delete_file]
  - name: db
    url: http://localhost:3002
    policy:
      read_only: true
`
	cfg := loadFromString(t, yaml)

	if cfg.Servers[0].Policy == nil {
		t.Fatal("expected policy on first server")
	}
	if len(cfg.Servers[0].Policy.AllowTools) != 2 {
		t.Errorf("expected 2 allow_tools, got %d", len(cfg.Servers[0].Policy.AllowTools))
	}
	if !cfg.Servers[1].Policy.ReadOnly {
		t.Error("expected read_only on second server")
	}
}

// --- Helpers ---

func loadFromString(t *testing.T, yaml string) *Config {
	t.Helper()
	cfg, err := loadFromStringErr(yaml)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return cfg
}

func loadFromStringErr(yaml string) (*Config, error) {
	dir, err := os.MkdirTemp("", "mcpx-test")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "mcpx.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		return nil, err
	}
	return Load(path)
}

func TestLimitsDefaultsAndOverrides(t *testing.T) {
	base := "servers:\n  - name: t\n    url: http://localhost:1\n"
	cfg := loadFromString(t, base)
	if got := cfg.EffectiveLimits(); got != DefaultLimits() {
		t.Errorf("no limits block: got %+v, want defaults", got)
	}
	cfg = loadFromString(t, base+"limits:\n  max_tools_per_server: 5\n  max_sse_event_bytes: 2048\n")
	got := cfg.EffectiveLimits()
	want := DefaultLimits()
	want.MaxToolsPerServer, want.MaxSSEEventBytes = 5, 2048
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestLimitsValidation(t *testing.T) {
	base := "servers:\n  - name: t\n    url: http://localhost:1\nlimits:\n"
	for _, tc := range []struct{ name, body, want string }{
		{"negative list bytes", "  max_tools_list_bytes: -1\n", "limits.max_tools_list_bytes must not be negative"},
		{"negative tools", "  max_tools_per_server: -5\n", "limits.max_tools_per_server must not be negative"},
		{"negative response", "  max_response_bytes: -1\n", "limits.max_response_bytes must not be negative"},
		{"negative sse", "  max_sse_event_bytes: -1\n", "limits.max_sse_event_bytes must not be negative"},
		{"too large", "  max_response_bytes: 9999999999999\n", "limits.max_response_bytes must be at most"},
		{"not a number", "  max_response_bytes: lots\n", "cannot unmarshal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromStringErr(base + tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestMaxRequestBytesLimit(t *testing.T) {
	base := "servers:\n  - name: t\n    url: http://localhost:1\n"
	if got := loadFromString(t, base).EffectiveLimits().MaxRequestBytes; got != 4<<20 {
		t.Errorf("default = %d, want 4 MiB", got)
	}
	// Zero means the default, like every other limit; it is not "unlimited".
	cfg := loadFromString(t, base+"limits:\n  max_request_bytes: 0\n")
	if got := cfg.EffectiveLimits().MaxRequestBytes; got != DefaultMaxRequestBytes {
		t.Errorf("0 = %d, want the default", got)
	}
	cfg = loadFromString(t, base+"limits:\n  max_request_bytes: 1024\n")
	if got := cfg.EffectiveLimits().MaxRequestBytes; got != 1024 {
		t.Errorf("1024 = %d", got)
	}
	for _, tc := range []struct{ body, want string }{
		{"  max_request_bytes: -1\n", "limits.max_request_bytes must not be negative"},
		{"  max_request_bytes: 9999999999999\n", "limits.max_request_bytes must be at most"},
	} {
		if _, err := loadFromStringErr(base + "limits:\n" + tc.body); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("err = %v, want containing %q", err, tc.want)
		}
	}
}

func TestAllowedHosts(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := Load(write("listen: \"127.0.0.1:8080\"\nallowed_hosts: [\"gw.example.com\", \"[::1]:8080\", \"*\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AllowedHosts) != 3 {
		t.Fatalf("AllowedHosts = %v", cfg.AllowedHosts)
	}
	for _, bad := range []string{"http://gw.example.com", "gw.example.com/x", "\"*.example.com\"", "\"\"", "gw:99999"} {
		_, err := Load(write("allowed_hosts: [" + bad + "]\n"))
		if err == nil || !strings.Contains(err.Error(), "allowed_hosts") {
			t.Errorf("entry %s: err = %v", bad, err)
		}
	}
}

func TestOpsRequireAuth(t *testing.T) {
	base := "listen: \":8080\"\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n"
	ok := []struct{ name, extra string }{
		{"default open", ""},
		{"explicit false", "ops:\n  require_auth: false\n"},
		{"bearer", "ops:\n  require_auth: true\nauth:\n  enabled: true\n  type: bearer\n  token: t\n"},
		{"api_key", "ops:\n  require_auth: true\nauth:\n  enabled: true\n  type: api_key\n  token: t\n"},
	}
	for _, tt := range ok {
		t.Run(tt.name, func(t *testing.T) { loadFromString(t, base+tt.extra) })
	}
	bad := []struct{ name, extra string }{
		{"no auth block", "ops:\n  require_auth: true\n"},
		{"auth disabled", "ops:\n  require_auth: true\nauth:\n  enabled: false\n  type: bearer\n  token: t\n"},
		{"type none", "ops:\n  require_auth: true\nauth:\n  enabled: true\n  type: none\n"},
		{"unknown ops key", "ops:\n  require_authh: true\n"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := loadFromStringErr(base + tt.extra); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestTrustedProxies(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := Load(write("listen: \"127.0.0.1:8080\"\ntrusted_proxies: [\"10.0.0.0/8\", \"192.0.2.1\", \"2001:db8::/32\", \"::1\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.TrustedProxies) != 4 {
		t.Fatalf("TrustedProxies = %v", cfg.TrustedProxies)
	}
	for _, bad := range []string{"10.0.0.0/33", "nonsense", "example.com", "\"\"", "\"fe80::1%eth0\"", "\"10.0.0.0/8,1.1.1.1\""} {
		_, err := Load(write("listen: \"127.0.0.1:8080\"\ntrusted_proxies: [\"10.0.0.0/8\", " + bad + "]\n"))
		if err == nil || !strings.Contains(err.Error(), "trusted_proxies[1]") {
			t.Errorf("entry %s: err = %v", bad, err)
		}
	}
}

// auth.enabled without a type used to load and run with no authentication
// (#189). It must be rejected, with an error that names auth.type.
func TestValidateAuthTypeRequiredWhenEnabled(t *testing.T) {
	base := "listen: \"127.0.0.1:8080\"\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n"
	const want = `auth.type is required when auth.enabled is true ("bearer", "api_key", "oauth" or "none")`
	bad := []struct{ name, auth string }{
		{"enabled only", "auth:\n  enabled: true\n"},
		{"empty type", "auth:\n  enabled: true\n  type: \"\"\n"},
		{"null type", "auth:\n  enabled: true\n  type:\n"},
		{"token, no type", "auth:\n  enabled: true\n  token: t\n"},
		{"token, empty type", "auth:\n  enabled: true\n  type: \"\"\n  token: t\n"},
		{"clients, no type", "auth:\n  enabled: true\n  clients:\n    - name: ci\n      token: t\n"},
		{"clients, empty type", "auth:\n  enabled: true\n  type: \"\"\n  clients:\n    - name: ci\n      token: t\n"},
		{"header, no type", "auth:\n  enabled: true\n  header: X-Key\n  token: t\n"},
		{"oauth block, no type", "auth:\n  enabled: true\n  oauth:\n    resource: https://gw.example.com\n    jwks_uri: https://as.example.com/jwks\n"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromStringErr(base + tt.auth)
			if err == nil {
				t.Fatal("config loaded; want an error")
			}
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %q, want it to contain %q", err, want)
			}
		})
	}

	ok := []struct{ name, auth string }{
		{"no auth block", ""},
		{"type none", "auth:\n  enabled: true\n  type: none\n"},
		{"bearer with token", "auth:\n  enabled: true\n  type: bearer\n  token: t\n"},
		{"disabled, no type", "auth:\n  enabled: false\n"},
		{"disabled, parked bearer block", "auth:\n  enabled: false\n  type: bearer\n  token: t\n"},
		{"disabled, token without type", "auth:\n  token: t\n"},
	}
	for _, tt := range ok {
		t.Run(tt.name, func(t *testing.T) { loadFromString(t, base+tt.auth) })
	}
}

// A blank cors.allowed_methods or cors.allowed_headers entry would be sent as
// an empty value or a dangling comma, so the load fails and names the field.
func TestCORSBlankEntriesRejected(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const base = "listen: \"127.0.0.1:8080\"\ncors:\n  enabled: true\n  allowed_origins: [\"https://app.example.com\"]\n"

	bad := []struct {
		name, yaml, want string
	}{
		{"empty method", "  allowed_methods: [\"\"]\n", "cors.allowed_methods[0]"},
		{"whitespace header", "  allowed_headers: [\" \"]\n", "cors.allowed_headers[0]"},
		// The YAML decoder drops the null, so the empty string is entry 1.
		{"null and empty around a method", "  allowed_methods: [null, \"POST\", \"\"]\n", "cors.allowed_methods[1]"},
		{"empty after a header", "  allowed_headers: [\"Content-Type\", \"\"]\n", "cors.allowed_headers[1]"},
		{"tab header", "  allowed_headers: [\"Content-Type\", \"\\t\"]\n", "cors.allowed_headers[1]"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(write(base + tt.yaml))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "empty") {
				t.Errorf("err = %v, want it to name %s and say the entry is empty", err, tt.want)
			}
		})
	}

	good := []struct {
		name, yaml string
	}{
		{"lists left out", ""},
		{"empty lists", "  allowed_methods: []\n  allowed_headers: []\n"},
		{"null lists", "  allowed_methods: ~\n  allowed_headers: ~\n"},
		{"set lists", "  allowed_methods: [POST]\n  allowed_headers: [Content-Type, X-Custom]\n"},
	}
	for _, tt := range good {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Load(write(base + tt.yaml)); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}

	// A disabled block is ignored at run time, so it must not stop the load.
	if _, err := Load(write("listen: \"127.0.0.1:8080\"\ncors:\n  enabled: false\n  allowed_methods: [\"\"]\n")); err != nil {
		t.Errorf("disabled block: unexpected error: %v", err)
	}
}

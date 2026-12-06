package config

import (
	"strings"
	"testing"
	"time"
)

// An unknown key in mcpx.yaml must fail the load, naming the key and its
// line, so a typo such as deny_toolz cannot silently drop a policy (#82).
func TestLoadRejectsUnknownKeys(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		key  string
		line string
	}{
		{
			name: "top level",
			yaml: `listen: "127.0.0.1:0"
servers:
  - name: a
    url: http://127.0.0.1:1/mcp
inspectoin:
  tool_integrity: warn
`,
			key:  "inspectoin",
			line: "line 5",
		},
		{
			name: "server policy",
			yaml: `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    policy:
      deny_toolz: [rm]
`,
			key:  "deny_toolz",
			line: "line 5",
		},
		{
			name: "per-client policy",
			yaml: `servers:
  - name: fs
    url: http://localhost:3001
clients:
  ci-bot:
    servers:
      fs:
        allow_tool: [read_file]
`,
			key:  "allow_tool",
			line: "line 8",
		},
		{
			name: "argument rule",
			yaml: `servers:
  - name: fs
    url: http://localhost:3001
    policy:
      tool_rules:
        read_file:
          args:
            path: { prefixx: "/ci/" }
`,
			key:  "prefixx",
			line: "line 8",
		},
		{
			name: "misplaced auth under a server",
			yaml: `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    auth:
      enabled: true
`,
			key:  "auth",
			line: "line 4",
		},
		{
			name: "yaml-ignored field name",
			yaml: `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    openapi:
      spec: spec.json
      parsed: {}
`,
			key:  "parsed",
			line: "line 6",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadFromStringErr(tc.yaml)
			if err == nil {
				t.Fatalf("expected unknown key %q to be rejected", tc.key)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.key) || !strings.Contains(msg, tc.line) {
				t.Errorf("error should name key %q and %s, got: %v", tc.key, tc.line, err)
			}
		})
	}
}

// Known keys and an empty document still load as before.
func TestLoadKnownKeysStillWork(t *testing.T) {
	cfg := loadFromString(t, `servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    policy:
      deny_tools: [rm]
`)
	if got := cfg.Servers[0].Policy.DenyTools; len(got) != 1 || got[0] != "rm" {
		t.Errorf("deny_tools not parsed: %v", got)
	}

	// An empty or comment-only file still loads with the defaults, as it
	// did before strict decoding (the decoder reports io.EOF for it).
	for _, doc := range []string{"", "# only a comment\n", "---\n"} {
		cfg, err := loadFromStringErr(doc)
		if err != nil {
			t.Fatalf("empty document %q: %v", doc, err)
		}
		if cfg.Listen != ":8080" {
			t.Errorf("empty document %q: listen = %q, want default", doc, cfg.Listen)
		}
	}
}

// Shapes that loaded before strict decoding and must keep loading: aliases
// and merge keys under known keys, durations, a null document, a UTF-8 BOM,
// and extra YAML documents after the first (which are not read).
func TestStrictDecodingKeepsValidShapes(t *testing.T) {
	cfg := loadFromString(t, `servers:
  - &base
    name: a
    url: http://127.0.0.1:1/mcp
    policy:
      deny_tools: [rm]
  - <<: *base
    name: b
inspection:
  tools_list_timeout: 45s
`)
	if len(cfg.Servers) != 2 || cfg.Servers[1].Name != "b" || cfg.Servers[1].Policy == nil ||
		cfg.Servers[1].Policy.DenyTools[0] != "rm" {
		t.Errorf("merge key not applied: %+v", cfg.Servers)
	}
	if cfg.Inspection == nil || time.Duration(cfg.Inspection.ToolsListTimeout) != 45*time.Second {
		t.Errorf("duration not parsed: %+v", cfg.Inspection)
	}

	for _, doc := range []string{"null\n", "~\n", "\ufefflisten: \":9090\"\n"} {
		if _, err := loadFromStringErr(doc); err != nil {
			t.Errorf("%q: %v", doc, err)
		}
	}

	multi := loadFromString(t, "listen: \":9091\"\n---\nnot_a_key: 1\n")
	if multi.Listen != ":9091" {
		t.Errorf("first document not read: listen = %q", multi.Listen)
	}
}

// A top-level key that only holds an anchor is an unknown key too. This is
// documented in docs/configuration.md: define the anchor on a real key.
func TestStrictDecodingRejectsAnchorHolderKey(t *testing.T) {
	_, err := loadFromStringErr(`x-defaults: &d
  deny_tools: [rm]
servers:
  - name: a
    url: http://127.0.0.1:1/mcp
    policy: *d
`)
	if err == nil || !strings.Contains(err.Error(), "x-defaults") {
		t.Errorf("expected x-defaults to be rejected as unknown, got %v", err)
	}
}

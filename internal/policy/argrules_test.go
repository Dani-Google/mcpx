package policy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

func makeCallWithArgs(toolName string, args map[string]any) *mcp.Request {
	params := mcp.ToolCallParams{Name: toolName, Arguments: args}
	data, _ := json.Marshal(params)
	return &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall, Params: data}
}

func strPtr(s string) *string { return &s }

func argEngine(rules map[string]config.ToolRule) *policy.Engine {
	return policy.New([]config.ServerConfig{
		{Name: "srv", URL: "http://localhost:3000", Policy: &config.Policy{ToolRules: rules}},
	}, nil)
}

func TestEvaluate_ArgRules(t *testing.T) {
	rules := map[string]config.ToolRule{
		"read_file": {Args: map[string]config.ArgRule{
			"path": {Prefix: "/data/"},
		}},
		"write_file": {Args: map[string]config.ArgRule{
			"path": {Prefix: "/data/", Suffix: ".txt"},
			"mode": {OneOf: []string{"w", "a"}},
		}},
		"query": {Args: map[string]config.ArgRule{
			"sql":   {Regex: "^SELECT ", Required: true},
			"limit": {Equals: strPtr("100")},
		}},
		"flagged": {Args: map[string]config.ArgRule{
			"force":   {Equals: strPtr("false")},
			"retries": {Equals: strPtr("3")},
		}},
	}

	tests := []struct {
		name       string
		tool       string
		args       map[string]any
		wantAllow  bool
		wantReason string // substring of denial reason
	}{
		{"prefix match", "read_file", map[string]any{"path": "/data/a.txt"}, true, ""},
		{"prefix mismatch", "read_file", map[string]any{"path": "/etc/passwd"}, false, "prefix"},
		{"traversal passes literal prefix (documented v1 limit)", "read_file", map[string]any{"path": "/data/../etc/passwd"}, true, ""},
		{"unlisted arg ignored", "read_file", map[string]any{"path": "/data/a", "extra": "anything"}, true, ""},
		{"absent non-required arg passes", "read_file", nil, true, ""},
		{"multiple constraints AND - both pass", "write_file", map[string]any{"path": "/data/a.txt", "mode": "w"}, true, ""},
		{"multiple constraints AND - suffix fails", "write_file", map[string]any{"path": "/data/a.exe", "mode": "w"}, false, "suffix"},
		{"one_of mismatch", "write_file", map[string]any{"path": "/data/a.txt", "mode": "x"}, false, "one_of"},
		{"regex match", "query", map[string]any{"sql": "SELECT * FROM t"}, true, ""},
		{"regex mismatch", "query", map[string]any{"sql": "DROP TABLE t"}, false, "regex"},
		{"required missing", "query", nil, false, "required argument"},
		{"number normalized", "query", map[string]any{"sql": "SELECT 1", "limit": float64(100)}, true, ""},
		{"number mismatch", "query", map[string]any{"sql": "SELECT 1", "limit": float64(99)}, false, "equals"},
		{"bool normalized", "flagged", map[string]any{"force": false}, true, ""},
		{"bool mismatch", "flagged", map[string]any{"force": true}, false, "equals"},
		{"int-valued float normalized without decimal", "flagged", map[string]any{"retries": float64(3)}, true, ""},
		{"non-scalar value fails closed", "read_file", map[string]any{"path": []any{"/data/a"}}, false, "non-scalar"},
		{"tool without rules unaffected", "unruled_tool", map[string]any{"anything": "goes"}, true, ""},
	}
	e := argEngine(rules)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := e.Evaluate("srv", "", makeCallWithArgs(tt.tool, tt.args))
			if res.Allowed != tt.wantAllow {
				t.Fatalf("Allowed = %v (reason %q), want %v", res.Allowed, res.Reason, tt.wantAllow)
			}
			if !tt.wantAllow && !strings.Contains(res.Reason, tt.wantReason) {
				t.Errorf("reason %q does not mention %q", res.Reason, tt.wantReason)
			}
		})
	}
}

// TestEvaluate_ArgRulesAfterAllowList verifies argument rules compose with
// allow/deny lists: the tool must pass the name checks AND its arg rules.
func TestEvaluate_ArgRulesAfterAllowList(t *testing.T) {
	e := policy.New([]config.ServerConfig{
		{Name: "srv", URL: "http://localhost:3000", Policy: &config.Policy{
			AllowTools: []string{"read_file"},
			ToolRules: map[string]config.ToolRule{
				"read_file": {Args: map[string]config.ArgRule{"path": {Prefix: "/data/"}}},
			},
		}},
	}, nil)

	if res := e.Evaluate("srv", "", makeCallWithArgs("read_file", map[string]any{"path": "/data/x"})); !res.Allowed {
		t.Errorf("allow-listed tool with valid args should pass, got %q", res.Reason)
	}
	if res := e.Evaluate("srv", "", makeCallWithArgs("read_file", map[string]any{"path": "/tmp/x"})); res.Allowed {
		t.Error("allow-listed tool with violating args must still be denied")
	}
	if res := e.Evaluate("srv", "", makeCallWithArgs("other_tool", nil)); res.Allowed {
		t.Error("tool outside allow list must be denied regardless of rules")
	}
}

// Argument rules must not hide tools from tools/list: visibility is
// name-level only.
func TestToolAllowed_IgnoresArgRules(t *testing.T) {
	e := argEngine(map[string]config.ToolRule{
		"read_file": {Args: map[string]config.ArgRule{"path": {Prefix: "/data/", Required: true}}},
	})
	if !e.ToolAllowed("srv", "", "read_file") {
		t.Error("tool with arg rules must stay visible in tools/list")
	}
}

// Numbers compare by their exact decimal text, never through float64 (#69).
func TestEvaluate_NumbersExact(t *testing.T) {
	e := argEngine(map[string]config.ToolRule{
		"t": {Args: map[string]config.ArgRule{"n": {Equals: strPtr("9007199254740992")}}},
	})
	call := func(num string) policy.Result {
		raw := `{"name":"t","arguments":{"n":` + num + `}}`
		return e.Evaluate("srv", "", &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall, Params: json.RawMessage(raw)})
	}
	if r := call("9007199254740992"); !r.Allowed {
		t.Errorf("2^53 must match itself: %q", r.Reason)
	}
	if r := call("9007199254740993"); r.Allowed || r.Code != policy.CodeArgRuleViolated {
		t.Errorf("2^53+1 must not match 2^53, got %+v", r)
	}
	if r := call("9.007199254740992e15"); !r.Allowed {
		t.Errorf("exponent form of 2^53 must match: %q", r.Reason)
	}
	if r := call("1e401"); r.Allowed || r.Code != policy.CodeArgNumberUnsupported {
		t.Errorf("1e401 must fail closed with arg_number_unsupported, got %+v", r)
	}
}

func TestCanonicalNumber(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"0", "0", true}, {"-0", "-0", true}, {"-0.0", "-0", true}, {"0e5", "0", true},
		{"1.0", "1", true}, {"1e2", "100", true}, {"1E+2", "100", true}, {"1.500", "1.5", true},
		{"0.5", "0.5", true}, {"1e-7", "0.0000001", true}, {"-1.25e-2", "-0.0125", true},
		{"1e21", "1000000000000000000000", true}, {"120", "120", true}, {"10.50e1", "105", true},
		{"9007199254740993", "9007199254740993", true},
		{"12345678901234567890", "12345678901234567890", true},
		{"1e400", "1" + strings.Repeat("0", 400), true},
		{"1e401", "", false}, {"1e-401", "", false}, {"1e99999999999", "", false},
		{"0e99999999999", "0", true}, {"-0.0e-99999", "-0", true}, {"0e99999", "0", true},
		{"1e00005", "100000", true}, {"1e-400", "0." + strings.Repeat("0", 399) + "1", true},
		{"1e0000000000400", "1" + strings.Repeat("0", 400), true}, {"1e12345", "", false},
	}
	for _, tt := range tests {
		got, ok := policy.CanonicalNumberForTest(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("canonicalNumber(%q) = %q,%v want %q,%v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestEvaluate_NumberExponentBounds(t *testing.T) {
	e := argEngine(map[string]config.ToolRule{
		"t": {Args: map[string]config.ArgRule{"n": {Prefix: "0"}}},
	})
	call := func(num string) policy.Result {
		raw := `{"name":"t","arguments":{"n":` + num + `}}`
		return e.Evaluate("srv", "", &mcp.Request{JSONRPC: "2.0", ID: 1, Method: mcp.MethodToolsCall, Params: json.RawMessage(raw)})
	}
	if r := call("1e-400"); !r.Allowed {
		t.Errorf("1e-400 must be accepted: %+v", r)
	}
	if r := call("1e-401"); r.Allowed || r.Code != policy.CodeArgNumberUnsupported {
		t.Errorf("1e-401 must be denied as unsupported: %+v", r)
	}
	if r := call("0e99999"); !r.Allowed {
		t.Errorf("zero with a huge exponent must be accepted: %+v", r)
	}
}

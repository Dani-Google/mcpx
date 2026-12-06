package policy_test

import (
	"encoding/json"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

func TestEvaluate_DeniesUnparseableToolCall(t *testing.T) {
	e := policy.New([]config.ServerConfig{{Name: "s", Policy: &config.Policy{DenyTools: []string{"rm"}}}}, nil)
	for name, params := range map[string]string{
		"arguments array":  `{"name":"rm","arguments":["x"]}`,
		"arguments string": `{"name":"rm","arguments":"x"}`,
		"name number":      `{"name":5}`,
		"empty name":       `{"arguments":{}}`,
		"params missing":   ``,
		"params string":    `"rm"`,
	} {
		t.Run(name, func(t *testing.T) {
			req := &mcp.Request{Method: mcp.MethodToolsCall}
			if params != "" {
				req.Params = json.RawMessage(params)
			}
			if res := e.Evaluate("s", "", req); res.Allowed {
				t.Error("unparseable tools/call was allowed")
			}
		})
	}
	for name, params := range map[string]string{
		"null arguments":   `{"name":"ok","arguments":null}`,
		"absent arguments": `{"name":"ok"}`,
	} {
		t.Run(name, func(t *testing.T) {
			req := &mcp.Request{Method: mcp.MethodToolsCall, Params: json.RawMessage(params)}
			if res := e.Evaluate("s", "", req); !res.Allowed {
				t.Errorf("denied: %s", res.Reason)
			}
		})
	}
}

func TestEngine_Configured(t *testing.T) {
	e := policy.New([]config.ServerConfig{{Name: "with", Policy: &config.Policy{ReadOnly: true}}, {Name: "empty", Policy: &config.Policy{}}, {Name: "rules", Policy: &config.Policy{ToolRules: map[string]config.ToolRule{"t": {}}}}, {Name: "allow", Policy: &config.Policy{AllowTools: []string{"a"}}}, {Name: "without"}},
		map[string]config.ClientConfig{"alice": {Servers: map[string]*config.Policy{"without": {DenyTools: []string{"rm"}}}}})
	for _, c := range []struct {
		server, client string
		want           bool
	}{{"with", "", true}, {"empty", "", false}, {"rules", "", true}, {"allow", "", true}, {"without", "", false}, {"without", "bob", false}, {"without", "alice", true}, {"unknown", "", false}} {
		if got := e.Configured(c.server, c.client); got != c.want {
			t.Errorf("Configured(%q,%q) = %v, want %v", c.server, c.client, got, c.want)
		}
	}
}

// Only tools with tool_rules get the case-folding check; other tools keep
// working with keys that differ only in case.
func TestEvaluate_CaseVariantArgsWithoutRules(t *testing.T) {
	e := policy.New([]config.ServerConfig{{Name: "s", Policy: &config.Policy{
		DenyTools: []string{"rm"},
		ToolRules: map[string]config.ToolRule{"ruled": {Args: map[string]config.ArgRule{"path": {Prefix: "/safe"}}}},
	}}}, nil)
	call := func(tool, args string) *mcp.Request {
		return &mcp.Request{Method: mcp.MethodToolsCall, Params: json.RawMessage(`{"name":"` + tool + `","arguments":` + args + `}`)}
	}
	if res := e.Evaluate("s", "", call("plain", `{"id":1,"ID":2,"a":1,"A":2}`)); !res.Allowed {
		t.Errorf("tool without rules denied: %s", res.Reason)
	}
	for _, args := range []string{`{"Path":"/etc"}`, `{"path":"/safe","Path":"/etc"}`, `{"path":"/safe","a":1,"A":2}`} {
		if res := e.Evaluate("s", "", call("ruled", args)); res.Allowed {
			t.Errorf("ruled tool allowed with %s", args)
		}
	}
}

func TestEvaluate_EmptyPolicyAllowsUnparseableCall(t *testing.T) {
	e := policy.New([]config.ServerConfig{{Name: "s", Policy: &config.Policy{}}}, nil)
	req := &mcp.Request{Method: mcp.MethodToolsCall, Params: json.RawMessage(`{"name":"x","arguments":["a"]}`)}
	if res := e.Evaluate("s", "", req); !res.Allowed {
		t.Errorf("empty policy denied: %s", res.Reason)
	}
}

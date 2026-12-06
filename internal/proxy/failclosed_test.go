package proxy_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
)

func eq(s string) *string { return &s }

// failClosedPolicy denies rm and constrains read_file's path argument.
func failClosedPolicy() *config.Policy {
	return &config.Policy{
		DenyTools: []string{"rm"},
		ToolRules: map[string]config.ToolRule{
			"read_file": {Args: map[string]config.ArgRule{"path": {Equals: eq("/safe")}}},
		},
	}
}

// Policy must never be skipped because a request could not be read the way
// the backend might read it. Each body is refused with 400 and a JSON-RPC
// error, before the backend, with inspection off and on (#50).
func TestGateway_PolicyFailsClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"echo":`+string(mustJSON(string(b)))+`}}`)
	}))
	t.Cleanup(srv.Close)

	bodies := map[string]string{
		// (a) tools/call params that cannot be parsed
		"arguments array":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":["x"]}}`,
		"arguments string": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":"x"}}`,
		"arguments number": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":5}}`,
		"name number":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":5}}`,
		"name array":       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["rm"]}}`,
		"params missing":   `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		"params string":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"rm"}`,
		"params array":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`,
		"params null":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`,
		"name missing":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`,
		// (b) ambiguous top-level keys and batches
		"Params variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"},"Params":{"name":"read_file"}}`,
		"params duplicate": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"},"params":{"name":"rm"}}`,
		"Method variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call","params":{"name":"rm"}}`,
		"method duplicate": `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call","params":{"name":"rm"}}`,
		"ID variant":       `{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/call","params":{"name":"rm"}}`,
		"JSONRPC variant":  `{"jsonrpc":"2.0","JSONRPC":"1.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"batch":            `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}]`,
		"batch of pings":   `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"trailing object":  `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rm"}}`,
		"bom":              "\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		// (b) top-level fields of the wrong type, invalid UTF-8, non-JSON whitespace
		"jsonrpc number":          `{"jsonrpc":2,"id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"jsonrpc true":            `{"jsonrpc":true,"id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"jsonrpc object":          `{"jsonrpc":{},"id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"jsonrpc array":           `{"jsonrpc":[],"id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"id 1e999":                `{"jsonrpc":"2.0","id":1e999,"method":"tools/call","params":{"name":"rm"}}`,
		"method number":           `{"jsonrpc":"2.0","id":1,"method":5,"params":{"name":"rm"}}`,
		"invalid utf-8":           "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"rm\xff\"}}",
		"params nested duplicate": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"o":{"a":1,"a":2}}}}`,
		"leading VT":              "\x0b" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"leading FF":              "\x0c" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"leading NBSP":            "\u00a0" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"leading NEL":             "\u0085" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}`,
		"trailing VT":             `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}` + "\x0b",
		"trailing FF":             `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}` + "\x0c",
		"trailing NBSP":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}` + "\u00a0",
		"trailing NEL":            `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm"}}` + "\u0085",
		"only FF":                 "\x0c",
		// (c) duplicate argument keys (case variants are policy denials, see TestGateway_ArgumentCaseVariantsDenied)
		"argument duplicate": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/shadow","path":"/safe"}}}`,
	}
	modes := map[string]func() *config.InspectionConfig{
		"inspection off": func() *config.InspectionConfig { return nil },
		"inspection on":  func() *config.InspectionConfig { return &config.InspectionConfig{} },
	}
	for mode, insp := range modes {
		for name, body := range bodies {
			t.Run(mode+"/"+name, func(t *testing.T) {
				hits.Store(0)
				im := integrity.ModeOff
				if insp() != nil {
					im = integrity.ModeEnforce
				}
				gw := newGateway(t, srv.URL, failClosedPolicy(), insp(), im)
				rec := post(gw, body)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
				}
				var resp mcp.Response
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil {
					t.Errorf("want JSON-RPC error, got %q", rec.Body.String())
				}
				if hits.Load() != 0 {
					t.Error("request reached the backend")
				}
			})
		}
	}
}

// Legitimate traffic is unaffected, with a policy configured and with
// inspection on or off.
func TestGateway_PolicyAllowsLegitimateTraffic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		id := mcp.RawID(b)
		if len(id) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(id)+`,"result":{"tools":[]}}`)
	}))
	t.Cleanup(srv.Close)
	bodies := map[string]string{
		"initialize":              `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`,
		"notification":            `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"ping":                    `{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		"tools/list":              `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		"tools/call object args":  `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/safe"}}}`,
		"tools/call null args":    `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"other","arguments":null}}`,
		"tools/call absent args":  `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"other"}}`,
		"tools/call empty args":   `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"other","arguments":{}}}`,
		"tools/call unicode":      `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"other","arguments":{"q":"héllo wörld 日本語 😀","é":1,"É2":2}}}`,
		"tools/call nested keys":  `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"other","arguments":{"o":{"a":1,"A":2}}}}`,
		"JSON whitespace around":  " \t\r\n" + `{"jsonrpc":"2.0","id":13,"method":"ping"}` + " \t\r\n",
		"leading whitespace":      "  \n" + `{"jsonrpc":"2.0","id":10,"method":"ping"}`,
		"client result":           `{"jsonrpc":"2.0","id":11,"result":{"roots":[]}}`,
		"params with other cases": `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"other","_meta":{"progressToken":1}}}`,
	}
	for _, mode := range []string{"inspection off", "inspection on"} {
		for name, body := range bodies {
			t.Run(mode+"/"+name, func(t *testing.T) {
				var insp *config.InspectionConfig
				im := integrity.ModeOff
				if mode == "inspection on" {
					insp, im = &config.InspectionConfig{}, integrity.ModeEnforce
				}
				gw := newGateway(t, srv.URL, failClosedPolicy(), insp, im)
				rec := post(gw, body)
				if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
					t.Fatalf("status = %d, want 200/202: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
	// A denied tool is still denied (403), not 400, when the call is well formed.
	gw := newGateway(t, srv.URL, failClosedPolicy(), nil, integrity.ModeOff)
	rec := post(gw, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm","arguments":{"x":1}}}`)
	if rec.Code != http.StatusForbidden {
		t.Errorf("denied tool: status = %d, want 403", rec.Code)
	}
}

// With no policy and no inspection the gateway makes no content decision, so
// requests pass through unchanged.
func TestGateway_NoPolicyNoInspectionUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	gw := newGateway(t, srv.URL, nil, nil, integrity.ModeOff)
	for name, body := range map[string]string{
		"batch":         `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"arguments str": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":"y"}}`,
		"Method":        `{"jsonrpc":"2.0","id":1,"Method":"ping"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if rec := post(gw, body); rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", rec.Code)
			}
		})
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// Argument keys that differ from a rule key only in case are refused by policy
// (403) for tools with argument rules, whatever else the call carries, with
// inspection off and on. Tools without rules are not affected.
func TestGateway_ArgumentCaseVariantsDenied(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
	}))
	t.Cleanup(srv.Close)
	pol := &config.Policy{ToolRules: map[string]config.ToolRule{
		"read_file": {Args: map[string]config.ArgRule{"path": {Prefix: "/safe"}}},
		"ask":       {Args: map[string]config.ArgRule{"ks": {Prefix: "ok"}}},
	}}
	call := func(tool, args string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	}
	denied := map[string]string{
		"lone Path":               call("read_file", `{"Path":"/etc/shadow"}`),
		"lone PATH":               call("read_file", `{"PATH":"/etc/shadow"}`),
		"escaped Path":            call("read_file", `{"\u0050ath":"/etc/shadow"}`),
		"path and Path":           call("read_file", `{"path":"/safe","Path":"/etc/shadow"}`),
		"Path and path":           call("read_file", `{"PATH":"/etc/shadow","path":"/safe"}`),
		"colliding other keys":    call("read_file", `{"path":"/safe","a":1,"A":2}`),
		"kelvin sign for k":       call("ask", `{"\u212as":"bad"}`),
		"long s for s":            call("ask", `{"k\u017f":"bad"}`),
		"kelvin and long s":       call("ask", `{"\u212a\u017f":"bad"}`),
		"kelvin next to exact ks": call("ask", `{"ks":"ok","\u212as":"bad"}`),
	}
	allowed := map[string]string{
		"exact key":                           call("read_file", `{"path":"/safe/x"}`),
		"unrelated key different case":        call("read_file", `{"path":"/safe/x","Other":1}`),
		"no rules, colliding keys":            call("other", `{"a":1,"A":2}`),
		"no rules, id and ID":                 call("other", `{"id":1,"ID":2}`),
		"no rules, kelvin":                    call("other", `{"ks":1,"\u212as":2}`),
		"exact rule key with unicode escapes": call("read_file", `{"p\u0061th":"/safe/x"}`),
	}
	for _, mode := range []string{"inspection off", "inspection on"} {
		newGW := func() *proxy.Gateway {
			var insp *config.InspectionConfig
			im := integrity.ModeOff
			if mode == "inspection on" {
				insp, im = &config.InspectionConfig{}, integrity.ModeEnforce
			}
			return newGateway(t, srv.URL, pol, insp, im)
		}
		for name, body := range denied {
			t.Run(mode+"/denied/"+name, func(t *testing.T) {
				hits.Store(0)
				rec := post(newGW(), body)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
				}
				if hits.Load() != 0 {
					t.Error("request reached the backend")
				}
			})
		}
		for name, body := range allowed {
			t.Run(mode+"/allowed/"+name, func(t *testing.T) {
				if rec := post(newGW(), body); rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
}

// With a policy and inspection off, duplicate keys are refused only at the
// top level of the message and anywhere inside tools/call params. Other
// messages keep working even if a nested object repeats a key.
func TestGateway_PolicyDuplicateKeysScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	gw := newGateway(t, srv.URL, failClosedPolicy(), nil, integrity.ModeOff)
	for name, body := range map[string]string{
		"client result":       `{"jsonrpc":"2.0","id":3,"result":{"a":1,"a":2}}`,
		"initialize":          `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"x":1,"x":2}}}`,
		"notification":        `{"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1,"p":2}}`,
		"extra top-level key": `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1,"extra":2}`,
	} {
		t.Run(name, func(t *testing.T) {
			if rec := post(gw, body); rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// A policy with no effective setting is not a policy: requests pass as before.
func TestGateway_EmptyPolicyUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	gw := newGateway(t, srv.URL, &config.Policy{}, nil, integrity.ModeOff)
	if rec := post(gw, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

// With an empty policy ({}) policy is not configured, so requests it cannot
// read are forwarded as before, and the engine itself allows them.
func TestGateway_EmptyPolicyForwardsUnparseableCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	gw := newGateway(t, srv.URL, &config.Policy{}, nil, integrity.ModeOff)
	for name, body := range map[string]string{
		"array arguments": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":["a"]}}`,
		"empty name":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if rec := post(gw, body); rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

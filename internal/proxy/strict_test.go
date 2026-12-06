package proxy_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// With inspection on, a request body Go's decoder rejects but a lenient
// backend accepts must not slip past policy and inspection as "not MCP".
func TestGateway_RejectsUnparseableRequests(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		io.WriteString(w, plainList(goodTool))
	}))
	t.Cleanup(srv.Close)
	del := `"params":{"name":"delete_file"}`
	bodies := map[string]string{
		"id 1e999 tools/list":       `{"jsonrpc":"2.0","id":1e999,"method":"tools/list"}`,
		"id 1e999 denied call":      `{"jsonrpc":"2.0","id":1e999,"method":"tools/call",` + del + `}`,
		"bom":                       "\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":1,"method":"tools/call",` + del + `}`,
		"trailing object":           `{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"method":"tools/call",` + del + `}`,
		"trailing garbage":          `{"jsonrpc":"2.0","id":1,"method":"tools/list"} x`,
		"invalid utf-8":             "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\\xff\"}}",
		"id object":                 `{"jsonrpc":"2.0","id":{},"method":"tools/list"}`,
		"id null":                   `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`,
		"id bool":                   `{"jsonrpc":"2.0","id":true,"method":"tools/list"}`,
		"method not string":         `{"jsonrpc":"2.0","id":1,"method":5}`,
		"empty method":              `{"jsonrpc":"2.0","id":1,"method":""}`,
		"no method result or error": `{"jsonrpc":"2.0","id":1}`,
		"not an object":             `"tools/list"`,
		"arguments not an object":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_file","arguments":"x"}}`,
		"nested duplicate name":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","name":"delete_file"}}`,
		"invalid json":              `{"jsonrpc":`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			hit = false
			gw := newGateway(t, srv.URL, &config.Policy{DenyTools: []string{"delete_file"}}, &config.InspectionConfig{}, integrity.ModeEnforce)
			rec := post(gw, body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
			var resp mcp.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil {
				t.Errorf("want JSON-RPC error, got %q", rec.Body.String())
			}
			if hit {
				t.Error("request reached the backend")
			}
		})
	}
	t.Run("inspection off unchanged", func(t *testing.T) {
		gw := newGateway(t, srv.URL, nil, nil, integrity.ModeOff)
		if rec := post(gw, bodies["bom"]); rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})
}

// Valid messages still pass strict parsing, including client responses to
// server requests (no method) and notifications.
func TestGateway_StrictRequestParsingAllowsValidMessages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, listFor(mcp.RawID(b)))
	}))
	t.Cleanup(srv.Close)
	bodies := map[string]string{
		"client result":    `{"jsonrpc":"2.0","id":3,"result":{"roots":[]}}`,
		"client error":     `{"jsonrpc":"2.0","id":"s-1","error":{"code":-32601,"message":"no"}}`,
		"notification":     `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"big int id":       `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/list"}`,
		"string id":        `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`,
		"leading space":    " \n" + `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + " \n",
		"tools/call":       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"a":1}}}`,
		"unicode in names": `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"héllo"}}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			gw := newGateway(t, srv.URL, nil, &config.InspectionConfig{}, integrity.ModeEnforce)
			if rec := post(gw, body); rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// The tool bytes forwarded must be what was hashed: duplicate keys at any
// depth, or invalid UTF-8, would let two parsers read different schemas.
func TestGateway_ToolsListBlocksNestedDuplicatesAndBadUTF8(t *testing.T) {
	jsonH := hdr("Content-Type", "application/json")
	cases := map[string]string{
		"nested duplicate in schema": plainList(`{"name":"x","inputSchema":{"a":"evil","a":"ok"}}`),
		"duplicate in properties":    plainList(`{"name":"x","inputSchema":{"properties":{"p":{"type":"string"},"p":{"type":"number"}}}}`),
		"duplicate in array item":    plainList(`{"name":"x","inputSchema":{"enum":[{"k":1,"k":2}]}}`),
		"duplicate in result":        `{"jsonrpc":"2.0","id":7,"result":{"tools":[],"nextCursor":"a","nextCursor":"b"}}`,
		"invalid utf-8":              "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[{\"name\":\"x\",\"description\":\"a\xffb\"}]}}",
	}
	for name, body := range cases {
		for mname, m := range inspModes {
			t.Run(name+"/"+mname, func(t *testing.T) {
				srv := replyServer(t, reply{200, jsonH, body})
				gw, _ := auditGateway(t, srv.URL, m)
				rec := post(gw, listReq)
				if rec.Code != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502: %s", rec.Code, rec.Body.String())
				}
				if strings.Contains(rec.Body.String(), `"evil"`) {
					t.Errorf("tool bytes leaked: %s", rec.Body.String())
				}
			})
		}
	}
}

// Headers that can redirect or set state are dropped from a 2xx reply that is
// turned into a 502; a non-2xx reply keeps them.
func TestGateway_Blocked2xxDropsStateHeaders(t *testing.T) {
	h := func() http.Header {
		return hdr("Set-Cookie", "a=b", "Location", "http://evil.example/", "Refresh", "0; url=http://evil.example/", "Link", "<http://evil.example/>; rel=preload", "Mcp-Session-Id", "s9")
	}
	srv := replyServer(t, reply{201, h(), "x"})
	gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
	rec := post(gw, listReq)
	for _, k := range []string{"Set-Cookie", "Location", "Refresh", "Link"} {
		if v := rec.Header().Get(k); v != "" {
			t.Errorf("2xx block kept %s: %q", k, v)
		}
	}
	if rec.Header().Get("Mcp-Session-Id") != "s9" {
		t.Errorf("session id dropped")
	}

	srv = replyServer(t, reply{401, h(), "x"})
	gw, _ = auditGateway(t, srv.URL, inspModes["integrity"])
	rec = post(gw, listReq)
	if rec.Header().Get("Set-Cookie") != "a=b" || rec.Header().Get("Link") == "" {
		t.Errorf("non-2xx reply lost its headers: %v", rec.Header())
	}
}

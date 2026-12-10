package proxy_test

import (
	"encoding/json"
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
)

// The decisions are pinned by testdata/conformance/headers.yaml. These tests
// cover what a vector can't: the HTTP reply, the audit entry, what reaches
// the backend, and repeated or odd header lines.

func TestGateway_HeaderMismatchRefusedAndAudited(t *testing.T) {
	reached := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(up.Close)
	cfg := &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: up.URL, Transport: "http"}}}
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	al, err := audit.New(config.AuditConfig{Enabled: true, Output: "file", Path: auditPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), nil, nil, metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}

	const body = `{"jsonrpc":"2.0","id":"a-7","method":"tools/call","params":{"name":"rm"}}`
	send := func(name string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(body))
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", name)
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec
	}

	rec := send("ls")
	if rec.Code != http.StatusBadRequest || reached != 0 {
		t.Fatalf("mismatch: status %d, backend calls %d, want 400 and 0", rec.Code, reached)
	}
	var reply struct {
		ID    string `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.ID != "a-7" || reply.Error.Code != -32020 {
		t.Errorf("reply %s, want id a-7 and code -32020", rec.Body)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	// The audit line names the tool the body would have called.
	for _, want := range []string{`"rm"`, `"tools/call"`, "Mcp-Name header does not match", "400"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("audit log lacks %s: %s", want, raw)
		}
	}

	if rec := send("rm"); rec.Code != http.StatusOK || reached != 1 {
		t.Errorf("match: status %d, backend calls %d, want 200 and 1", rec.Code, reached)
	}
}

func TestGateway_HeaderLines(t *testing.T) {
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(up.Close)
	gw := newGatewayFromConfig(t, &config.Config{Servers: []config.ServerConfig{{Name: "up", URL: up.URL, Transport: "http"}}})

	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ls"}}`
	named := func(tool string) string { return strings.Replace(call, `"ls"`, `"`+tool+`"`, 1) }
	for _, tc := range []struct {
		name, httpMethod, body string
		header                 http.Header
		want                   int
	}{
		{"second Mcp-Name differs", "POST", call, http.Header{"Mcp-Name": {"ls", "rm"}}, 400},
		{"second Mcp-Method differs", "POST", call, http.Header{"Mcp-Method": {"tools/call", "ping"}}, 400},
		{"empty Mcp-Name", "POST", call, http.Header{"Mcp-Name": {""}}, 400},
		{"raw UTF-8 Mcp-Name", "POST", named("é"), http.Header{"Mcp-Name": {"é"}}, 400},
		{"overlapping markers", "POST", named("=?base64?="), http.Header{"Mcp-Name": {"=?base64?="}}, 400},
		{"lone surrogate in the body", "POST", named(`\ud800`), http.Header{"Mcp-Name": {"=?base64?77+9?="}}, 400},
		{"case-variant name key", "POST", `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"a","Name":"b"}}`, http.Header{"Mcp-Name": {"b"}}, 400},
		{"name is not a string", "POST", `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":null}}`, http.Header{"Mcp-Name": {""}}, 400},
		{"no params", "POST", `{"jsonrpc":"2.0","id":1,"method":"resources/read"}`, http.Header{"Mcp-Name": {"x"}}, 400},
		{"later version", "POST", call, http.Header{"Mcp-Protocol-Version": {"2027-01-01"}}, 400},
		{"version that is not a date", "POST", call, http.Header{"Mcp-Protocol-Version": {"draft"}}, 200},
		{"GET without a body", "GET", "", http.Header{"Mcp-Method": {"tools/list"}, "Mcp-Protocol-Version": {"2026-07-28"}}, 200},
		{"batch, headers required", "POST", "[" + call + "]", http.Header{"Mcp-Protocol-Version": {"2026-07-28"}}, 400},
		{"null id, headers required", "POST", strings.Replace(call, `"id":1`, `"id":null`, 1), http.Header{"Mcp-Protocol-Version": {"2026-07-28"}}, 400},
		{"real U+FFFD in the name", "POST", named("\ufffd"), http.Header{"Mcp-Name": {"=?base64?77+9?="}}, 200},
		{"escaped U+FFFD in the name", "POST", named(`\ufffd`), http.Header{"Mcp-Name": {"=?base64?77+9?="}}, 200},
		{"surrogate pair in the name", "POST", named(`\ud83d\ude00`), http.Header{"Mcp-Name": {"=?base64?8J+YgA==?="}}, 200},
		{"underscore name", "POST", call, http.Header{"Mcp_name": {"rm"}}, 400},
		{"underscore method beside the real one", "POST", call, http.Header{"Mcp-Method": {"tools/call"}, "Mcp_method": {"ping"}}, 400},
		{"underscore name that matches", "POST", call, http.Header{"Mcp_name": {"ls"}}, 200},
		{"underscore headers are not the required ones", "POST", call, http.Header{"Mcp_name": {"ls"}, "Mcp_method": {"tools/call"}, "Mcp-Protocol-Version": {"2026-07-28"}}, 400},
		{"Base64 with stray bits", "POST", call, http.Header{"Mcp-Name": {"=?base64?bHN=?="}}, 400},
		{"case-variant name key, header matches one", "POST", `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"a","Name":"b"}}`, http.Header{"Mcp-Name": {"a"}}, 400},
		{"duplicate method key, header matches one", "POST", strings.Replace(call, `"method"`, `"method":"tools/list","method"`, 1), http.Header{"Mcp-Method": {"tools/call"}}, 400},
		{"version with a suffix", "POST", call, http.Header{"Mcp-Protocol-Version": {"2026-07-281"}}, 200},
		{"client response", "POST", `{"jsonrpc":"2.0","id":1,"result":{}}`, http.Header{"Mcp-Protocol-Version": {"2026-07-28"}}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.httpMethod, "/mcp/up", strings.NewReader(tc.body))
			for k, v := range tc.header {
				req.Header[k] = v
			}
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("status %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}

	// Accepted headers reach the backend unchanged, Mcp-Param-* included.
	req := httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(call))
	req.Header.Set("Mcp-Name", "=?base64?bHM=?=")
	req.Header.Set("Mcp-Param-Region", "eu")
	gw.ServeHTTP(httptest.NewRecorder(), req)
	if got.Get("Mcp-Name") != "=?base64?bHM=?=" || got.Get("Mcp-Param-Region") != "eu" {
		t.Errorf("backend got Mcp-Name %q and Mcp-Param-Region %q", got.Get("Mcp-Name"), got.Get("Mcp-Param-Region"))
	}
}

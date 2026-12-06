package proxy_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// openStreamServer sends body as an SSE reply, flushes it, and keeps the
// stream open until the test ends.
func openStreamServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, body)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	return srv
}

func timed(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("did not return within %v", d)
	}
}

// A backend that sends the response and keeps the stream open must not hang
// the request: parsing stops at the first matching response.
func TestGateway_SSEResponseThenOpenStreamReturnsPromptly(t *testing.T) {
	srv := openStreamServer(t, sseEvent(plainList(goodTool)))
	gw, _ := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{ToolsListTimeout: config.Duration(20 * time.Second)}, integrity.ModeEnforce})
	var rec *httptest.ResponseRecorder
	timed(t, 5*time.Second, func() { rec = post(gw, listReq) })
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "good") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

// A stream that never delivers a matching response is cut off at the
// configured timeout and fails closed.
func TestGateway_SSEStallHitsTimeout(t *testing.T) {
	srv := openStreamServer(t, ": keepalive\n\n")
	gw, read := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{ToolsListTimeout: config.Duration(300 * time.Millisecond)}, integrity.ModeEnforce})
	var rec *httptest.ResponseRecorder
	timed(t, 5*time.Second, func() { rec = post(gw, listReq) })
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "timed out waiting for the tools/list reply (inspection.tools_list_timeout)") {
		t.Errorf("reason text missing: %s", rec.Body.String())
	}
	if e := read(); len(e) != 1 || e[0]["allowed"] != false {
		t.Errorf("audit = %v", e)
	}
}

// Only the first matching response counts; later events are never read.
func TestGateway_SSEFirstMatchWins(t *testing.T) {
	body := sseEvent(plainList(goodTool)) + sseEvent(plainList(evilTool))
	srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), body})
	gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
	rec := post(gw, listReq)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "evil") || !strings.Contains(rec.Body.String(), "good") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestGateway_ToolsListTimeoutValidated(t *testing.T) {
	cfg := &config.Config{
		Listen:     ":8080",
		Servers:    []config.ServerConfig{{Name: "a", URL: "http://127.0.0.1:1", Transport: "http"}},
		Inspection: &config.InspectionConfig{ToolsListTimeout: config.Duration(-time.Second)},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "tools_list_timeout") {
		t.Fatalf("want tools_list_timeout error, got %v", err)
	}
}

// B: names inside tools/call params must be unambiguous, with or without
// inspection, so the policy sees what the backend sees.
func TestGateway_RejectsAmbiguousToolCallParams(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	call := func(params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + params + `}`
	}
	bodies := map[string]string{
		"name case variant":     call(`{"name":"forbidden","Name":"allowed"}`),
		"duplicate name":        call(`{"name":"forbidden","name":"allowed"}`),
		"arguments case":        call(`{"name":"allowed","arguments":{"a":1},"Arguments":{"a":2}}`),
		"duplicate in args":     call(`{"name":"allowed","arguments":{"path":"/safe","path":"/etc/shadow"}}`),
		"nested duplicate args": call(`{"name":"allowed","arguments":{"o":{"path":"/safe","path":"/etc/shadow"}}}`),
	}
	for name, body := range bodies {
		for iname, insp := range map[string]*config.InspectionConfig{"inspection on": {}, "inspection off": nil} {
			t.Run(name+"/"+iname, func(t *testing.T) {
				hit = false
				mode := integrity.ModeOff
				if insp != nil {
					mode = integrity.ModeEnforce
				}
				gw := newGateway(t, srv.URL, &config.Policy{DenyTools: []string{"forbidden"}}, insp, mode)
				rec := post(gw, body)
				if rec.Code != http.StatusBadRequest || hit {
					t.Fatalf("status = %d hit=%v: %s", rec.Code, hit, rec.Body.String())
				}
				var resp mcp.Response
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil {
					t.Errorf("want JSON-RPC error, got %q", rec.Body.String())
				}
			})
		}
	}
}

// C: the audit entry carries the status the client really got.
func TestGateway_AuditRecordsRealStatus(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`
	t.Run("backend 500", func(t *testing.T) {
		srv := replyServer(t, reply{500, hdr("Content-Type", "application/json"), `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`})
		gw, read := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{}, integrity.ModeWarn})
		if rec := post(gw, call); rec.Code != 500 {
			t.Fatalf("status = %d", rec.Code)
		}
		if e := read(); len(e) != 1 || e[0]["status_code"] != float64(500) {
			t.Errorf("audit = %v", e)
		}
	})
	t.Run("unreachable backend", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		gw, read := auditGateway(t, url, inspMode{&config.InspectionConfig{}, integrity.ModeWarn})
		if rec := post(gw, call); rec.Code != 502 {
			t.Fatalf("status = %d", rec.Code)
		}
		if e := read(); len(e) != 1 || e[0]["status_code"] != float64(502) {
			t.Errorf("audit = %v", e)
		}
	})
	t.Run("ok", func(t *testing.T) {
		srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), `{"jsonrpc":"2.0","id":1,"result":{}}`})
		gw, read := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{}, integrity.ModeWarn})
		post(gw, call)
		if e := read(); len(e) != 1 || e[0]["status_code"] != float64(200) || e[0]["allowed"] != true {
			t.Errorf("audit = %v", e)
		}
	})
	t.Run("passed-through backend error status on tools/list", func(t *testing.T) {
		srv := replyServer(t, reply{404, nil, `{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"session gone"}}`})
		gw, read := auditGateway(t, srv.URL, inspModes["integrity"])
		post(gw, listReq)
		if e := read(); len(e) != 1 || e[0]["status_code"] != float64(404) || e[0]["allowed"] != true {
			t.Errorf("audit = %v", e)
		}
	})
}

// D: a non-2xx tools/list reply that is a well-formed JSON-RPC error carries
// no tools, so it passes with its status and headers.
func TestGateway_ErrorOnlyNon2xxToolsListPasses(t *testing.T) {
	errBody := `{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"session gone"}}`
	srv := replyServer(t, reply{404, hdr("Mcp-Session-Id", "s1", "Retry-After", "5", "Etag", `"x"`), errBody})
	gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
	rec := post(gw, listReq)
	if rec.Code != 404 || rec.Header().Get("Retry-After") != "5" || rec.Header().Get("Mcp-Session-Id") != "s1" {
		t.Fatalf("got %d %v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "session gone") {
		t.Errorf("backend error body lost: %s", rec.Body.String())
	}
	if rec.Header().Get("Etag") != "" {
		t.Errorf("body header Etag kept")
	}

	// Not error-only: still blocked with the generic error.
	for name, body := range map[string]string{
		"error and result": `{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"m"},"result":{"tools":[` + evilTool + `]}}`,
		"plain text":       "nope",
		"batch":            "[" + errBody + "]",
		"duplicate keys":   `{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"a","message":"b"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := replyServer(t, reply{404, nil, body})
			gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
			rec := post(gw, listReq)
			if rec.Code != 404 || !strings.Contains(rec.Body.String(), "blocked") || strings.Contains(rec.Body.String(), "evil") {
				t.Errorf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// A tools/list request with no id is a notification; an empty 202 answers it.
func TestGateway_ToolsListNotificationAccepted(t *testing.T) {
	srv := replyServer(t, reply{202, nil, ""})
	gw, read := auditGateway(t, srv.URL, inspModes["integrity"])
	rec := post(gw, `{"jsonrpc":"2.0","method":"tools/list"}`)
	if rec.Code != 202 || rec.Body.Len() != 0 {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if e := read(); len(e) != 1 || e[0]["allowed"] != true {
		t.Errorf("audit = %v", e)
	}
	// With an id, an empty 202 is still blocked.
	if rec := post(gw, listReq); rec.Code != http.StatusBadGateway {
		t.Errorf("202 for a request with an id: status %d", rec.Code)
	}
}

// E: SSE ids match by value, and a string never matches a number.
func TestGateway_SSEIDMatchingIsSemanticAndTypeStrict(t *testing.T) {
	mk := func(id string) string {
		return sseEvent(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[` + goodTool + `]}}`)
	}
	cases := []struct {
		name, reqID, respID string
		match               bool
	}{
		{"same int", `1`, `1`, true},
		{"1 equals 1.0", `1`, `1.0`, true},
		{"1 equals 1e0", `1`, `1e0`, true},
		{"10 equals 1e1", `10`, `1E1`, true},
		{"big ints differ", `9007199254740993`, `9007199254740992`, false},
		{"big ints equal", `9007199254740993`, `9007199254740993.0`, true},
		{"string equal", `"a"`, `"a"`, true},
		{"string escaped", `"a"`, `"a"`, true},
		{"string vs number", `1`, `"1"`, false},
		{"number vs string", `"1"`, `1`, false},
		{"null", `1`, `null`, false},
		{"huge exponent", `1`, `1e999999999`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), mk(tc.respID)})
			gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
			rec := post(gw, `{"jsonrpc":"2.0","id":`+tc.reqID+`,"method":"tools/list"}`)
			if tc.match && rec.Code != 200 {
				t.Errorf("want match, got %d %s", rec.Code, rec.Body.String())
			}
			if !tc.match && rec.Code != http.StatusBadGateway {
				t.Errorf("want block, got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// F: headers describing the backend's body do not survive re-encoding.
func TestGateway_ReencodedReplyDropsBodyHeaders(t *testing.T) {
	srv := replyServer(t, reply{200, hdr("Content-Type", "application/json", "Etag", `"v1"`, "Digest", "sha-256=x",
		"Content-Md5", "abc", "Content-Range", "bytes 0-1/2", "Mcp-Session-Id", "s1"), plainList(goodTool)})
	gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
	rec := post(gw, listReq)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, k := range []string{"Etag", "Digest", "Content-Md5", "Content-Range"} {
		if v := rec.Header().Get(k); v != "" {
			t.Errorf("%s kept: %q", k, v)
		}
	}
	if rec.Header().Get("Mcp-Session-Id") != "s1" {
		t.Errorf("session id dropped")
	}
}

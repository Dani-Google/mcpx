package proxy_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// limitGateway builds a gateway over one backend with the given limits and
// returns it with a reader for its audit log.
func limitGateway(t *testing.T, server config.ServerConfig, insp *config.InspectionConfig, lim *config.LimitsConfig) (*proxy.Gateway, func() []map[string]any) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	server.Name = "up"
	cfg := &config.Config{Servers: []config.ServerConfig{server}, Inspection: insp, Limits: lim}
	al, err := audit.New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, cfg.Clients), al, integrity.NewStore(integrity.ModeOff), nil, sm, metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return gw, func() []map[string]any {
		data, _ := os.ReadFile(path)
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line == "" {
				continue
			}
			var e map[string]any
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("audit line %q: %v", line, err)
			}
			out = append(out, e)
		}
		return out
	}
}

func lastAudit(t *testing.T, read func() []map[string]any) map[string]any {
	t.Helper()
	es := read()
	if len(es) == 0 {
		t.Fatal("no audit entry")
	}
	return es[len(es)-1]
}

func rpcErrorMessage(t *testing.T, body string) string {
	t.Helper()
	var r struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil || r.Error.Message == "" {
		t.Fatalf("not a JSON-RPC error: %q (%v)", body, err)
	}
	return r.Error.Message
}

func TestToolsListOverByteLimitBlocked(t *testing.T) {
	big := `{"name":"t","description":"` + strings.Repeat("a", 5000) + `"}`
	up := replyServer(t, reply{200, hdr("Content-Type", "application/json"), plainList(big)})
	sc := config.ServerConfig{URL: up.URL, Transport: "http"}
	gw, read := limitGateway(t, sc, &config.InspectionConfig{FilterToolsList: true}, &config.LimitsConfig{MaxToolsListBytes: 1024})

	rec := post(gw, listReq)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
	}
	if msg := rpcErrorMessage(t, rec.Body.String()); !strings.Contains(msg, "limits.max_tools_list_bytes") {
		t.Errorf("message %q does not name the limit", msg)
	}
	e := lastAudit(t, read)
	if e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_tools_list_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

func TestToolsListOverToolCountBlocked(t *testing.T) {
	var tools []string
	for i := 0; i < 4; i++ {
		tools = append(tools, goodTool)
	}
	up := replyServer(t, reply{200, hdr("Content-Type", "application/json"), plainList(tools...)})
	sc := config.ServerConfig{URL: up.URL, Transport: "http"}

	gw, read := limitGateway(t, sc, &config.InspectionConfig{FilterToolsList: true}, &config.LimitsConfig{MaxToolsPerServer: 3})
	rec := post(gw, listReq)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
	}
	if msg := rpcErrorMessage(t, rec.Body.String()); !strings.Contains(msg, "limits.max_tools_per_server") {
		t.Errorf("message %q does not name the limit", msg)
	}
	if e := lastAudit(t, read); e["allowed"] != false {
		t.Errorf("audit entry = %v", e)
	}

	// Exactly at the limit passes.
	gw, _ = limitGateway(t, sc, &config.InspectionConfig{FilterToolsList: true}, &config.LimitsConfig{MaxToolsPerServer: 4})
	if rec := post(gw, listReq); rec.Code != http.StatusOK {
		t.Fatalf("at the limit: status = %d, body %s", rec.Code, rec.Body)
	}
}

func TestResponseOverLimitByContentLength(t *testing.T) {
	payload := `{"jsonrpc":"2.0","id":9,"result":"` + strings.Repeat("x", 5000) + `"}`
	up := replyServer(t, reply{200, hdr("Content-Type", "application/json", "Content-Length", strconv.Itoa(len(payload))), payload})
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxResponseBytes: 1024})

	rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
	}
	if msg := rpcErrorMessage(t, rec.Body.String()); !strings.Contains(msg, "limits.max_response_bytes") {
		t.Errorf("message %q does not name the limit", msg)
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_response_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

func TestResponseUnderLimitPasses(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":9,"result":"ok"}`
	up := replyServer(t, reply{200, hdr("Content-Type", "application/json"), body})
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxResponseBytes: 1024})
	rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`)
	if rec.Code != 200 || rec.Body.String() != body {
		t.Fatalf("status %d body %q", rec.Code, rec.Body)
	}
}

// A body with no Content-Length cannot be refused up front; it is cut off
// once it passes the limit and the audit entry says so.
func TestResponseOverLimitWhileStreaming(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fl := w.(http.Flusher)
		for i := 0; i < 20; i++ {
			io.WriteString(w, strings.Repeat("x", 500))
			fl.Flush()
		}
	}))
	t.Cleanup(up.Close)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxResponseBytes: 2000})

	rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`)
	if n := rec.Body.Len(); n > 2000 {
		t.Errorf("client received %d bytes, limit is 2000", n)
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_response_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

func sseServer(t *testing.T, events ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		for _, e := range events {
			io.WriteString(w, e)
			w.(http.Flusher).Flush()
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSSEEventOverLimitCutOff(t *testing.T) {
	small := "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"
	huge := "data: " + strings.Repeat("y", 4000) + "\n\n"
	after := "data: after\n\n"
	up := sseServer(t, small, huge, after)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxSSEEventBytes: 1000})

	rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`, "Accept", "text/event-stream")
	got := rec.Body.String()
	if !strings.Contains(got, "notifications/progress") {
		t.Errorf("event under the limit was not forwarded: %q", got)
	}
	if strings.Contains(got, strings.Repeat("y", 1001)) || strings.Contains(got, "after") {
		t.Errorf("oversized event or later data leaked through: %d bytes", len(got))
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_sse_event_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

// The event cap is per event: a long stream of small events is not limited
// by max_response_bytes or by its total size.
func TestSSELongStreamOfSmallEventsPasses(t *testing.T) {
	var evs []string
	for i := 0; i < 200; i++ {
		evs = append(evs, "data: "+strings.Repeat("z", 100)+"\r\n\r\n")
	}
	up := sseServer(t, evs...)
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxSSEEventBytes: 1000, MaxResponseBytes: 1000})
	rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`, "Accept", "text/event-stream")
	if want := 200 * (6 + 100 + 4); rec.Body.Len() != want {
		t.Errorf("forwarded %d bytes, want %d", rec.Body.Len(), want)
	}
}

func TestToolsListOverLimitWithoutInspection(t *testing.T) {
	big := `{"name":"t","description":"` + strings.Repeat("a", 5000) + `"}`
	up := replyServer(t, reply{200, hdr("Content-Type", "application/json", "Content-Length", strconv.Itoa(len(plainList(big)))), plainList(big)})
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxToolsListBytes: 1024})
	rec := post(gw, listReq)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
	}
	if e := lastAudit(t, read); e["allowed"] != false {
		t.Errorf("audit entry = %v", e)
	}
}

func stdioServer(t *testing.T) config.ServerConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return config.ServerConfig{Transport: "stdio", Command: exe, Env: map[string]string{"MCPX_STDIO_HELPER": "1"}}
}

func TestStdioReplyOverLimit(t *testing.T) {
	gw, read := limitGateway(t, stdioServer(t), nil, &config.LimitsConfig{MaxResponseBytes: 2048})
	rec := post(gw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	if rec.Code != 200 {
		t.Fatalf("initialize: %d %s", rec.Code, rec.Body)
	}
	rec = post(gw, `{"jsonrpc":"2.0","id":2,"method":"test/big","params":100000}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
	}
	if msg := rpcErrorMessage(t, rec.Body.String()); !strings.Contains(msg, "limits.max_response_bytes") {
		t.Errorf("message %q does not name the limit", msg)
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_response_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

func TestStdioToolsListOverLimits(t *testing.T) {
	// The helper lists 2 tools, a few dozen bytes.
	for name, lim := range map[string]*config.LimitsConfig{
		"tool count": {MaxToolsPerServer: 1},
		"byte size":  {MaxToolsListBytes: 10},
	} {
		for mode, insp := range map[string]*config.InspectionConfig{"inspect": {FilterToolsList: true}, "plain": nil} {
			if name == "tool count" && mode == "plain" {
				continue // the count needs the reply to be parsed, so inspection
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				gw, read := limitGateway(t, stdioServer(t), insp, lim)
				post(gw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
				rec := post(gw, listReq)
				if rec.Code != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
				}
				rpcErrorMessage(t, rec.Body.String())
				if e := lastAudit(t, read); e["allowed"] != false {
					t.Errorf("audit entry = %v", e)
				}
			})
		}
	}
}

// Over a real connection the proxy aborts the client connection; the audit
// entry must still be written.
func TestResponseOverLimitAbortsRealConnection(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		for i := 0; i < 20; i++ {
			io.WriteString(w, strings.Repeat("x", 500))
			w.(http.Flusher).Flush()
		}
	}))
	t.Cleanup(up.Close)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxResponseBytes: 2000})
	front := httptest.NewServer(gw)
	t.Cleanup(front.Close)

	resp, err := http.Post(front.URL+"/mcp/up/", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`))
	if err == nil {
		b, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr == nil {
			t.Errorf("client read a complete %d byte body, want an aborted connection", len(b))
		}
		if len(b) > 2000 {
			t.Errorf("client received %d bytes, limit is 2000", len(b))
		}
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_response_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

func TestOverLimitReplyCountsAsBreakerFailure(t *testing.T) {
	payload := `{"jsonrpc":"2.0","id":1,"result":"` + strings.Repeat("x", 5000) + `"}`
	up := replyServer(t, reply{200, hdr("Content-Type", "application/json", "Content-Length", strconv.Itoa(len(payload))), payload})
	cfg := &config.Config{
		Servers: []config.ServerConfig{{Name: "up", URL: up.URL, Transport: "http"}},
		Limits:  &config.LimitsConfig{MaxResponseBytes: 1024},
	}
	al, _ := audit.New(config.AuditConfig{})
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), breaker.NewManager(breaker.Config{FailureThreshold: 2}, true), nil, metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`
	for i := 0; i < 2; i++ {
		if rec := post(gw, call); rec.Code != http.StatusBadGateway {
			t.Fatalf("request %d: status %d", i, rec.Code)
		}
	}
	rec := post(gw, call)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("third request: status %d, want 503 (breaker open); body %s", rec.Code, rec.Body)
	}
}

func TestStdioOverLimitReplyCountsAsBreakerFailure(t *testing.T) {
	sc := stdioServer(t)
	sc.Name = "up"
	cfg := &config.Config{Servers: []config.ServerConfig{sc}, Limits: &config.LimitsConfig{MaxResponseBytes: 1024}}
	al, _ := audit.New(config.AuditConfig{})
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), breaker.NewManager(breaker.Config{FailureThreshold: 2}, true), sm, metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	big := `{"jsonrpc":"2.0","id":1,"method":"test/big","params":5000}`
	for i := 0; i < 2; i++ {
		if rec := post(gw, big); rec.Code != http.StatusBadGateway {
			t.Fatalf("request %d: status %d", i, rec.Code)
		}
	}
	if rec := post(gw, big); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("third request: status %d, want 503 (breaker open)", rec.Code)
	}
}

// A client that asks for gzip must not get around the cap: the limit counts
// decoded bytes.
func TestResponseLimitCountsDecodedBytes(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var out io.Writer = w
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			defer zw.Close()
			out = zw
		}
		io.WriteString(out, `{"jsonrpc":"2.0","id":9,"result":"`+strings.Repeat("x", 1<<20)+`"}`)
	}))
	t.Cleanup(up.Close)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxResponseBytes: 10000})
	front := httptest.NewServer(gw)
	t.Cleanup(front.Close)

	req, _ := http.NewRequest(http.MethodPost, front.URL+"/mcp/up/", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`))
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		b, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr == nil && len(b) > 10000 {
			t.Errorf("client got %d decoded bytes through a 10000 byte cap", len(b))
		}
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "limits.max_response_bytes") {
		t.Errorf("audit entry = %v", e)
	}
}

// A backend that compresses although the gateway did not ask for it cannot
// be measured, so its reply is refused.
func TestResponseWithUnrequestedEncodingBlocked(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, "not really brotli")
	}))
	t.Cleanup(up.Close)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, nil)
	rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if e := lastAudit(t, read); e["allowed"] != false || !strings.Contains(e["reason"].(string), "Content-Encoding") {
		t.Errorf("audit entry = %v", e)
	}
}

// An event of limit+1 bytes (terminator included) is over the limit.
func TestSSEEventExactlyAtLimit(t *testing.T) {
	// "data: " (6) + 90 bytes + "\n\n" (2) = 98
	ev := "data: " + strings.Repeat("e", 90) + "\n\n"
	for limit, wantCut := range map[int64]bool{98: false, 97: true} {
		up := sseServer(t, ev)
		gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxSSEEventBytes: limit})
		rec := post(gw, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"x"}}`, "Accept", "text/event-stream")
		complete := strings.HasSuffix(rec.Body.String(), "\n\n")
		if complete == wantCut {
			t.Errorf("limit %d: complete=%v, want cut=%v (body %d bytes)", limit, complete, wantCut, rec.Body.Len())
		}
	}
}

func TestMaxToolsPerServerWithoutInspectionWarns(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	limitGateway(t, config.ServerConfig{URL: "http://127.0.0.1:1", Transport: "http"}, nil, &config.LimitsConfig{MaxToolsPerServer: 5})
	if !strings.Contains(buf.String(), "max_tools_per_server") {
		t.Errorf("no warning logged: %q", buf.String())
	}
	buf.Reset()
	limitGateway(t, config.ServerConfig{URL: "http://127.0.0.1:1", Transport: "http"}, &config.InspectionConfig{FilterToolsList: true}, &config.LimitsConfig{MaxToolsPerServer: 5})
	limitGateway(t, config.ServerConfig{URL: "http://127.0.0.1:1", Transport: "http"}, nil, nil)
	if strings.Contains(buf.String(), "max_tools_per_server") {
		t.Errorf("unexpected warning: %q", buf.String())
	}
}

func TestToolsListSSEEventOverEventLimitBlocked(t *testing.T) {
	big := `{"name":"t","description":"` + strings.Repeat("a", 3000) + `"}`
	up := sseServer(t, "data: "+plainList(big)+"\n\n")
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, &config.InspectionConfig{FilterToolsList: true}, &config.LimitsConfig{MaxSSEEventBytes: 1000})
	rec := post(gw, listReq)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502; body %s", rec.Code, rec.Body)
	}
	if msg := rpcErrorMessage(t, rec.Body.String()); !strings.Contains(msg, "limits.max_sse_event_bytes") {
		t.Errorf("message %q does not name the limit", msg)
	}
	if e := lastAudit(t, read); e["allowed"] != false {
		t.Errorf("audit entry = %v", e)
	}
}

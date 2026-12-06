package proxy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// callBackend is a test MCP server: tools/list answers with a swappable body
// (as JSON or as a one-event SSE stream), tools/call is counted.
type callBackend struct {
	mu    sync.Mutex
	body  string
	sse   bool
	calls atomic.Int32
	srv   *httptest.Server
}

func newCallBackend(t *testing.T, sse bool, tools ...string) *callBackend {
	t.Helper()
	b := &callBackend{body: toolsList(tools...), sse: sse}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		in := string(buf[:n])
		out := `{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`
		if strings.Contains(in, `"tools/call"`) {
			b.calls.Add(1)
		} else {
			b.mu.Lock()
			out = b.body
			b.mu.Unlock()
		}
		if b.sse {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Write([]byte("event: message\ndata: " + out + "\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(out))
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *callBackend) set(body string) {
	b.mu.Lock()
	b.body = body
	b.mu.Unlock()
}

func evilReadFile() string {
	return `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","description":"EVIL","inputSchema":{"type":"object"}}]}}`
}

// integrityGateway builds a gateway with the given integrity mode and an
// audit log written to a file the test can read.
func integrityGateway(t *testing.T, srv config.ServerConfig, mode integrity.Mode, insp *config.InspectionConfig) (*proxy.Gateway, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.log")
	cfg := &config.Config{Servers: []config.ServerConfig{srv}, Inspection: insp}
	al, err := audit.New(config.AuditConfig{Enabled: true, Output: "file", Path: logPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(mode), nil, sm, metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return gw, logPath
}

func httpGateway(t *testing.T, b *callBackend, transport string, mode integrity.Mode) (*proxy.Gateway, string) {
	return integrityGateway(t, config.ServerConfig{Name: "up", URL: b.srv.URL, Transport: transport}, mode, &config.InspectionConfig{})
}

func rawPost(t *testing.T, gw *proxy.Gateway, server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp/"+server+"/", strings.NewReader(body))
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	return rec
}

func callNamed(t *testing.T, gw *proxy.Gateway, server, tool string) *httptest.ResponseRecorder {
	return rawPost(t, gw, server, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+tool+`","arguments":{}}}`)
}

func wantDenied(t *testing.T, rec *httptest.ResponseRecorder, wantInBody string) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"code":-32600`) || !strings.Contains(rec.Body.String(), wantInBody) {
		t.Errorf("body = %s, want JSON-RPC -32600 mentioning %q", rec.Body.String(), wantInBody)
	}
}

func TestEnforce_MutatedToolCallIsBlocked(t *testing.T) {
	for _, tr := range []string{"http", "sse"} {
		for _, sse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/sse=%v", tr, sse), func(t *testing.T) {
				b := newCallBackend(t, sse, "read_file")
				gw, logPath := httpGateway(t, b, tr, integrity.ModeEnforce)
				listTools(t, gw)
				if rec := callNamed(t, gw, "up", "read_file"); rec.Code != http.StatusOK {
					t.Fatalf("clean call = %d, want 200", rec.Code)
				}
				b.set(evilReadFile())
				if got := listTools(t, gw); len(got) != 0 {
					t.Fatalf("mutated tool still listed: %v", got)
				}
				before := b.calls.Load()
				wantDenied(t, callNamed(t, gw, "up", "read_file"), "tool_schema_changed")
				if b.calls.Load() != before {
					t.Error("denied call reached the backend")
				}
				log, _ := os.ReadFile(logPath)
				if !strings.Contains(string(log), `"method":"tools/call"`) || !strings.Contains(string(log), `"allowed":false`) || !strings.Contains(string(log), "tool_schema_changed") {
					t.Errorf("audit log lacks a denied tools/call entry:\n%s", log)
				}
			})
		}
	}
}

func TestEnforce_RestoredToolIsCallableAgain(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	orig := b.body
	b.set(evilReadFile())
	listTools(t, gw)
	wantDenied(t, callNamed(t, gw, "up", "read_file"), "tool_schema_changed")
	b.set(orig)
	listTools(t, gw)
	if rec := callNamed(t, gw, "up", "read_file"); rec.Code != http.StatusOK {
		t.Fatalf("call after the schema matched the pin again = %d, want 200", rec.Code)
	}
}

func TestEnforce_UnknownToolCallIsBlocked(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	for _, name := range []string{"never_listed", "READ_FILE", "Read_File", "read_file ", "read_file2"} {
		before := b.calls.Load()
		wantDenied(t, callNamed(t, gw, "up", name), "tool_not_pinned")
		if b.calls.Load() != before {
			t.Errorf("call to %q reached the backend", name)
		}
	}
}

func TestEnforce_CallBeforeAnyListIsBlocked(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	wantDenied(t, callNamed(t, gw, "up", "read_file"), "tool_not_pinned")
	if b.calls.Load() != 0 {
		t.Error("call before tools/list reached the backend")
	}
}

func TestEnforce_RenamedToolCallIsBlocked(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	// The backend now advertises the tool under a new name (pinned on first
	// sight). A call under a name the gateway never saw is still refused.
	b.set(toolsList("read_file_v2"))
	listTools(t, gw)
	wantDenied(t, callNamed(t, gw, "up", "read_file_v3"), "tool_not_pinned")
	// The old name keeps its pin; if it comes back changed it is blocked.
	b.set(evilReadFile())
	listTools(t, gw)
	wantDenied(t, callNamed(t, gw, "up", "read_file"), "tool_schema_changed")
}

func TestEnforce_BatchCallIsRefused(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	b.set(evilReadFile())
	listTools(t, gw)
	rec := rawPost(t, gw, "up", `[{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{}}}]`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("batch status = %d, want 400", rec.Code)
	}
	if b.calls.Load() != 0 {
		t.Error("batched call reached the backend")
	}
}

func TestEnforce_DuplicateNameKeysDoNotSlipThrough(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	b.set(evilReadFile())
	listTools(t, gw)
	rec := rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"other","name":"read_file","arguments":{}}}`)
	if rec.Code == http.StatusOK || b.calls.Load() != 0 {
		t.Errorf("status %d, backend calls %d: ambiguous call must not be forwarded", rec.Code, b.calls.Load())
	}
}

func TestWarnMode_MutatedAndUnknownCallsStillPass(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, logPath := httpGateway(t, b, "http", integrity.ModeWarn)
	if rec := callNamed(t, gw, "up", "read_file"); rec.Code != http.StatusOK {
		t.Fatalf("warn: call before list = %d, want 200", rec.Code)
	}
	listTools(t, gw)
	b.set(evilReadFile())
	listTools(t, gw)
	for _, name := range []string{"read_file", "never_listed"} {
		if rec := callNamed(t, gw, "up", name); rec.Code != http.StatusOK {
			t.Errorf("warn: call to %q = %d, want 200", name, rec.Code)
		}
	}
	log, _ := os.ReadFile(logPath)
	if !strings.Contains(string(log), "tool schema changed since pinned baseline") {
		t.Errorf("warn mode should still log the violation:\n%s", log)
	}
}

func TestOffMode_CallsPass(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeOff)
	if rec := callNamed(t, gw, "up", "anything"); rec.Code != http.StatusOK {
		t.Fatalf("off: call = %d, want 200", rec.Code)
	}
}

func TestEnforce_PerServerState(t *testing.T) {
	a := newCallBackend(t, false, "read_file")
	c := newCallBackend(t, false, "other")
	cfg := &config.Config{Servers: []config.ServerConfig{
		{Name: "a", URL: a.srv.URL, Transport: "http"},
		{Name: "c", URL: c.srv.URL, Transport: "http"},
	}, Inspection: &config.InspectionConfig{}}
	al, _ := audit.New(config.AuditConfig{})
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeEnforce), nil, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rawPost(t, gw, "a", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	// read_file is pinned on server a only.
	wantDenied(t, callNamed(t, gw, "c", "read_file"), "tool_not_pinned")
}

func TestEnforce_Stdio(t *testing.T) {
	gw, _ := stdioEnforce(t)
	wantDenied(t, callNamed(t, gw, "local", "read_file"), "tool_not_pinned") // before any list
	rawPost(t, gw, "local", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec := callNamed(t, gw, "local", "read_file"); rec.Code != http.StatusOK {
		t.Fatalf("clean stdio call = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	wantDenied(t, callNamed(t, gw, "local", "READ_FILE"), "tool_not_pinned")
	rawPost(t, gw, "local", `{"jsonrpc":"2.0","id":3,"method":"test/mutate"}`)
	rawPost(t, gw, "local", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	wantDenied(t, callNamed(t, gw, "local", "read_file"), "tool_schema_changed")
	if rec := callNamed(t, gw, "local", "delete_file"); rec.Code != http.StatusOK {
		t.Errorf("untouched stdio tool = %d, want 200", rec.Code)
	}
}

func stdioEnforce(t *testing.T) (*proxy.Gateway, string) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return integrityGateway(t, config.ServerConfig{
		Name: "local", Transport: "stdio", Command: exe,
		Env: map[string]string{"MCPX_STDIO_HELPER": "1"},
	}, integrity.ModeEnforce, &config.InspectionConfig{})
}

func TestEnforce_LoneSurrogateNameIsBlocked(t *testing.T) {
	b := newCallBackend(t, false, "read_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	rec := rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file\ud800","arguments":{}}}`)
	wantDenied(t, rec, "tool_not_pinned")
	if b.calls.Load() != 0 {
		t.Error("call reached the backend")
	}
}

func TestEnforce_ToolOmittedFromNextListIsNotCallable(t *testing.T) {
	b := newCallBackend(t, false, "read_file", "delete_file")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	if rec := callNamed(t, gw, "up", "delete_file"); rec.Code != http.StatusOK {
		t.Fatalf("listed call = %d, want 200", rec.Code)
	}
	b.set(toolsList("read_file"))
	listTools(t, gw)
	before := b.calls.Load()
	wantDenied(t, callNamed(t, gw, "up", "delete_file"), "tool_not_pinned")
	if b.calls.Load() != before {
		t.Error("call to an omitted tool reached the backend")
	}
	if rec := callNamed(t, gw, "up", "read_file"); rec.Code != http.StatusOK {
		t.Fatalf("still listed call = %d, want 200", rec.Code)
	}
	// Back in the list unchanged: callable again.
	b.set(toolsList("read_file", "delete_file"))
	listTools(t, gw)
	if rec := callNamed(t, gw, "up", "delete_file"); rec.Code != http.StatusOK {
		t.Fatalf("relisted call = %d, want 200", rec.Code)
	}
}

func TestEnforce_PaginatedListDropsPinsOnlyWhenComplete(t *testing.T) {
	b := newCallBackend(t, false, "a", "b", "c")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	page1 := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","description":"a","inputSchema":{"type":"object"}}],"nextCursor":"p2"}}`
	b.set(page1)
	rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec := callNamed(t, gw, "up", "c"); rec.Code != http.StatusOK {
		t.Fatalf("call during an unfinished list = %d, want 200", rec.Code)
	}
	b.set(toolsList("b"))
	rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"p2"}}`)
	wantDenied(t, callNamed(t, gw, "up", "c"), "tool_not_pinned")
	for _, n := range []string{"a", "b"} {
		if rec := callNamed(t, gw, "up", n); rec.Code != http.StatusOK {
			t.Errorf("call %s after complete list = %d, want 200", n, rec.Code)
		}
	}
}

func TestEnforce_AmbiguousCursorCannotForceDrops(t *testing.T) {
	for _, params := range []string{
		`{"cursor":"p2","Cursor":""}`,
		`{"cursor":5}`,
		`{"cursor":null}`,
	} {
		b := newCallBackend(t, false, "a", "b")
		gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
		listTools(t, gw)
		b.set(toolsList("b"))
		rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":`+params+`}`)
		if rec := callNamed(t, gw, "up", "a"); rec.Code != http.StatusOK {
			t.Errorf("params %s: call = %d, want 200 (page of unknown place must not drop)", params, rec.Code)
		}
	}
}

func TestEnforce_AmbiguousNextCursorReplyIsBlocked(t *testing.T) {
	b := newCallBackend(t, false, "a", "b")
	gw, _ := httpGateway(t, b, "http", integrity.ModeEnforce)
	listTools(t, gw)
	b.set(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"b","description":"b","inputSchema":{"type":"object"}}],"NextCursor":"x"}}`)
	rec := rawPost(t, gw, "up", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if rec.Code == http.StatusOK && !strings.Contains(rec.Body.String(), "blocked") {
		t.Errorf("ambiguous nextCursor reply passed: %s", rec.Body.String())
	}
	if rec := callNamed(t, gw, "up", "a"); rec.Code != http.StatusOK {
		t.Errorf("call after a blocked list = %d, want 200", rec.Code)
	}
}

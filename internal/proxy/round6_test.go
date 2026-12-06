package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// The client gets back the id it sent, not the backend's spelling of it.
func TestGateway_ReplyIDIsTheClientsID(t *testing.T) {
	reply1e2 := `{"jsonrpc":"2.0","id":1e2,"result":{"tools":[` + goodTool + `]}}`
	for name, r := range map[string]reply{
		"sse":  {200, hdr("Content-Type", "text/event-stream"), sseEvent(reply1e2)},
		"json": {200, hdr("Content-Type", "application/json"), reply1e2},
	} {
		t.Run(name, func(t *testing.T) {
			srv := replyServer(t, r)
			gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
			rec := post(gw, `{"jsonrpc":"2.0","id":100,"method":"tools/list"}`)
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"id":100,`) || strings.Contains(rec.Body.String(), "1e2") {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// A JSON reply must answer the request it was sent for.
func TestGateway_JSONReplyIDMismatchBlocked(t *testing.T) {
	cases := map[string]string{
		"other number":   `{"jsonrpc":"2.0","id":99,"result":{"tools":[` + evilTool + `]}}`,
		"string vs int":  `{"jsonrpc":"2.0","id":"7","result":{"tools":[` + evilTool + `]}}`,
		"null id result": `{"jsonrpc":"2.0","id":null,"result":{"tools":[` + evilTool + `]}}`,
		"missing id":     `{"jsonrpc":"2.0","result":{"tools":[` + evilTool + `]}}`,
		"error other id": `{"jsonrpc":"2.0","id":99,"error":{"code":1,"message":"m"}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), body})
			gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
			rec := post(gw, listReq)
			if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "evil") {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	// A JSON-RPC error with a null id is how a backend reports a parse error.
	t.Run("error with null id passes", func(t *testing.T) {
		srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`})
		gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
		if rec := post(gw, listReq); rec.Code != 200 || !strings.Contains(rec.Body.String(), "parse") {
			t.Fatalf("got %d %s", rec.Code, rec.Body.String())
		}
	})
}

// A server-to-client request inside the stream cannot be answered while the
// gateway inspects: block now rather than wait for the timeout.
func TestGateway_SSEServerRequestBlocksImmediately(t *testing.T) {
	body := sseEvent(`{"jsonrpc":"2.0","id":3,"method":"sampling/createMessage","params":{}}`)
	srv := openStreamServer(t, body)
	gw, read := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{ToolsListTimeout: config.Duration(20 * time.Second)}, integrity.ModeEnforce})
	var rec *httptest.ResponseRecorder
	timed(t, 5*time.Second, func() { rec = post(gw, listReq) })
	if rec.Code != http.StatusBadGateway ||
		!strings.Contains(rec.Body.String(), "server request inside tools/list stream is not supported while inspecting") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if e := read(); len(e) != 1 || e[0]["allowed"] != false {
		t.Errorf("audit = %v", e)
	}
}

// MCP forbids null request ids, and a null id can never be matched.
func TestGateway_RejectsNullRequestID(t *testing.T) {
	srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), plainList(goodTool)})
	gw := newGateway(t, srv.URL, nil, &config.InspectionConfig{}, integrity.ModeEnforce)
	if rec := post(gw, `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	gw = newGateway(t, srv.URL, nil, nil, integrity.ModeOff)
	if rec := post(gw, `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`); rec.Code != http.StatusOK {
		t.Errorf("inspection off: status = %d, want 200", rec.Code)
	}
}

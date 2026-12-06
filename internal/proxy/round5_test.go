package proxy_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// The read deadline fires on its own goroutine; run it against replies that
// complete at about the same moment. Under -race this fails if the timer
// callback and the handler touch the same response fields.
func TestGateway_TimeoutRacingCompletion(t *testing.T) {
	for _, body := range []string{
		sseEvent(plainList(goodTool)),
		"data: {not json\n\n",
	} {
		srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), body})
		for i := 0; i < 150; i++ {
			d := time.Duration(1+i%40) * 25 * time.Microsecond
			gw, _ := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{ToolsListTimeout: config.Duration(d)}, integrity.ModeEnforce})
			rec := post(gw, listReq)
			if rec.Code != 200 && rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
		}
	}
	// JSON path too.
	srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), plainList(goodTool)})
	for i := 0; i < 150; i++ {
		d := time.Duration(1+i%40) * 25 * time.Microsecond
		gw, _ := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{ToolsListTimeout: config.Duration(d)}, integrity.ModeEnforce})
		if rec := post(gw, listReq); rec.Code != 200 && rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d", rec.Code)
		}
	}
}

// A parse failure that happens before the deadline is reported as what it is,
// not as a timeout.
func TestGateway_ParseErrorIsNotReportedAsTimeout(t *testing.T) {
	srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), "[1]"})
	gw, _ := auditGateway(t, srv.URL, inspMode{&config.InspectionConfig{ToolsListTimeout: config.Duration(time.Minute)}, integrity.ModeEnforce})
	rec := post(gw, listReq)
	if rec.Code != 502 || strings.Contains(rec.Body.String(), "timed out") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

// Rejections echo the request id when it can be read safely.
func TestGateway_StrictRejectionEchoesReadableID(t *testing.T) {
	srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), plainList(goodTool)})
	cases := []struct{ name, body, want string }{
		{"duplicate key", `{"jsonrpc":"2.0","id":5,"method":"tools/list","method":"x"}`, `"id":5`},
		{"big int id", `{"jsonrpc":"2.0","id":9007199254740993,"Method":"tools/list"}`, `"id":9007199254740993`},
		{"string id", `{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"a","Name":"b"}}`, `"id":"abc"`},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"tools/list"}`, `"id":null`},
		{"1e999 id", `{"jsonrpc":"2.0","id":1e999,"method":"tools/list"}`, `"id":null`},
		{"unparseable body", `{"jsonrpc":"2.0","id":5,`, `"id":null`},
		{"batch", `[{"jsonrpc":"2.0","id":5,"method":"tools/list"}]`, `"id":null`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := newGateway(t, srv.URL, nil, &config.InspectionConfig{}, integrity.ModeEnforce)
			rec := post(gw, tc.body)
			if rec.Code != 400 || !strings.Contains(rec.Body.String(), tc.want) {
				t.Errorf("got %d %s, want %s", rec.Code, rec.Body.String(), tc.want)
			}
		})
	}
}

// SSE: empty event name means "message"; a leading BOM is stripped.
func TestGateway_SSESpecDetails(t *testing.T) {
	data := "data: " + plainList(goodTool) + "\n\n"
	cases := map[string]string{
		"empty event name": "event:\n" + data,
		"event message":    "event: message\n" + data,
		"bom":              "\xef\xbb\xbf" + data,
		"bom with event":   "\xef\xbb\xbfevent: message\n" + data,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), body})
			gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
			rec := post(gw, listReq)
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), "good") {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	t.Run("other event type blocked", func(t *testing.T) {
		srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), "event: ping\n" + data})
		gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
		if rec := post(gw, listReq); rec.Code != 502 {
			t.Fatalf("got %d", rec.Code)
		}
	})
}

// Every id the gateway accepts in a request must be matchable in a reply.
func TestGateway_RejectsRequestIDsThatCannotBeMatched(t *testing.T) {
	srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), plainList(goodTool)})
	long := strings.Repeat("1", 70)
	for name, id := range map[string]string{
		"70 digits":       long,
		"huge exponent":   `1e300000`,
		"tiny exponent":   `1e-500`,
		"long fraction":   `0.` + strings.Repeat("1", 70),
		"negative 70 dig": `-` + long,
	} {
		t.Run(name, func(t *testing.T) {
			gw := newGateway(t, srv.URL, nil, &config.InspectionConfig{}, integrity.ModeEnforce)
			rec := post(gw, `{"jsonrpc":"2.0","id":`+id+`,"method":"tools/list"}`)
			if rec.Code != 400 {
				t.Errorf("status = %d, want 400", rec.Code)
			}
		})
	}
	t.Run("60 digits ok", func(t *testing.T) {
		id := strings.Repeat("1", 60)
		srv := replyServer(t, reply{200, hdr("Content-Type", "application/json"), listFor([]byte(id))})
		gw := newGateway(t, srv.URL, nil, &config.InspectionConfig{}, integrity.ModeEnforce)
		if rec := post(gw, `{"jsonrpc":"2.0","id":`+id+`,"method":"tools/list"}`); rec.Code != 200 {
			t.Errorf("status = %d", rec.Code)
		}
	})
}

// The 16 MiB cap counts bytes the parser consumed, not read-ahead: an event
// that ends just under the cap is accepted, one over it is blocked.
func TestGateway_SSECapCountsConsumedBytes(t *testing.T) {
	const limit = 16 << 20
	build := func(total int) string {
		head := `{"jsonrpc":"2.0","id":7,"result":{"tools":[` + goodTool + `],"_meta":{"pad":"`
		tail := `"}}}`
		overhead := len("data: ") + len(head) + len(tail) + len("\n\n")
		return "data: " + head + strings.Repeat("a", total-overhead) + tail + "\n\n"
	}
	t.Run("just under", func(t *testing.T) {
		body := build(limit - 10)
		srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), body})
		gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
		rec := post(gw, listReq)
		if rec.Code != 200 {
			t.Fatalf("status = %d: %.200s", rec.Code, rec.Body.String())
		}
		var resp mcp.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
	})
	t.Run("over", func(t *testing.T) {
		body := build(limit + 10)
		srv := replyServer(t, reply{200, hdr("Content-Type", "text/event-stream"), body})
		gw, _ := auditGateway(t, srv.URL, inspModes["integrity"])
		if rec := post(gw, listReq); rec.Code != 502 {
			t.Fatalf("status = %d", rec.Code)
		}
	})
}

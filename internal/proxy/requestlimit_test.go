package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/ratelimit"
)

const reqLimit = 2048

// callBody returns a valid tools/call request of exactly n bytes.
func callBody(t *testing.T, n int) string {
	t.Helper()
	pre := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"text":"`
	suf := `"}}}`
	pad := n - len(pre) - len(suf)
	if pad < 0 {
		t.Fatalf("n too small")
	}
	b := pre + strings.Repeat("a", pad) + suf
	if len(b) != n {
		t.Fatalf("len = %d, want %d", len(b), n)
	}
	return b
}

type upstreamRec struct {
	hits  atomic.Int64
	bytes atomic.Int64
}

func bodyCountingUpstream(t *testing.T) (*httptest.Server, *upstreamRec) {
	t.Helper()
	rec := &upstreamRec{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.hits.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		rec.bytes.Add(n)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":9,"result":{}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

// reqVariants covers policy and inspection on and off.
var reqVariants = []struct {
	name   string
	policy *config.Policy
	insp   *config.InspectionConfig
}{
	{"plain", nil, nil},
	{"policy", &config.Policy{DenyTools: []string{"rm"}}, nil},
	{"inspection", nil, &config.InspectionConfig{FilterToolsList: true}},
	{"policy+inspection", &config.Policy{DenyTools: []string{"rm"}}, &config.InspectionConfig{FilterToolsList: true}},
}

func checkTooLarge(t *testing.T, rec *httptest.ResponseRecorder, read func() []map[string]any) {
	t.Helper()
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	msg := rpcErrorMessage(t, rec.Body.String())
	if !strings.Contains(msg, "request_too_large") || !strings.Contains(msg, "limits.max_request_bytes") {
		t.Errorf("message %q should carry the code and name the limit", msg)
	}
	e := lastAudit(t, read)
	if e["allowed"] != false || e["status_code"] != float64(413) || !strings.Contains(e["reason"].(string), "request_too_large") || e["server"] != "up" {
		t.Errorf("audit entry = %v", e)
	}
}

func TestRequestBodyLimit(t *testing.T) {
	for _, v := range reqVariants {
		t.Run(v.name, func(t *testing.T) {
			up, rec := bodyCountingUpstream(t)
			sc := config.ServerConfig{URL: up.URL, Transport: "http", Policy: v.policy}
			gw, read := limitGateway(t, sc, v.insp, &config.LimitsConfig{MaxRequestBytes: reqLimit})

			// Exactly the limit is allowed and arrives whole.
			ok := callBody(t, reqLimit)
			if r := post(gw, ok); r.Code != http.StatusOK {
				t.Fatalf("exact limit: status %d, body %s", r.Code, r.Body)
			}
			if rec.hits.Load() != 1 || rec.bytes.Load() != reqLimit {
				t.Fatalf("upstream got %d hits, %d bytes", rec.hits.Load(), rec.bytes.Load())
			}

			// One byte more is refused, with a known length ...
			r := post(gw, callBody(t, reqLimit+1))
			checkTooLarge(t, r, read)
			if rec.hits.Load() != 1 {
				t.Fatal("an oversized body reached the backend")
			}

			// ... and with no declared length (chunked): stop at limit+1.
			req := httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(callBody(t, reqLimit+1)))
			req.ContentLength = -1
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)
			checkTooLarge(t, w, read)
			if rec.hits.Load() != 1 {
				t.Fatal("an oversized chunked body reached the backend")
			}
		})
	}
}

// A huge body is never read in full, whether or not its length is declared.
func TestRequestBodyLimitStopsReading(t *testing.T) {
	up, rec := bodyCountingUpstream(t)
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxRequestBytes: reqLimit})
	for _, declared := range []bool{true, false} {
		src := &countingReader{r: io.LimitReader(zeros{}, 1<<30)}
		req := httptest.NewRequest(http.MethodPost, "/mcp/up/", src)
		req.ContentLength = -1
		if declared {
			req.ContentLength = 1 << 30
		}
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("declared=%v: status %d", declared, w.Code)
		}
		if n := src.n.Load(); n > reqLimit+4096 {
			t.Errorf("declared=%v: read %d bytes of a %d byte limit", declared, n, reqLimit)
		}
		if declared && src.n.Load() != 0 {
			t.Errorf("a declared oversized length should be refused before reading, read %d", src.n.Load())
		}
	}
	if rec.hits.Load() != 0 {
		t.Fatal("backend was called")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func TestRequestBodyLimitDefault(t *testing.T) {
	up, rec := bodyCountingUpstream(t)
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, nil)
	if r := post(gw, callBody(t, 4<<20)); r.Code != http.StatusOK {
		t.Fatalf("4 MiB: status %d", r.Code)
	}
	if r := post(gw, callBody(t, 4<<20+1)); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("4 MiB + 1: status %d", r.Code)
	}
	if rec.hits.Load() != 1 {
		t.Fatalf("hits = %d", rec.hits.Load())
	}
}

// The limit also applies to a stdio backend, with nothing written to the child.
func TestRequestBodyLimitStdio(t *testing.T) {
	gw, read := limitGateway(t, stdioServer(t), nil, &config.LimitsConfig{MaxRequestBytes: reqLimit})
	checkTooLarge(t, post(gw, callBody(t, reqLimit+1)), read)
}

// chain builds the production order: global limit, body cap, per-tool limit.
func chain(gw *proxy.Gateway, rl *ratelimit.Limiter) http.Handler {
	return rl.Global()(gw.LimitRequestBody(rl.PerTool()(gw)))
}

func newRL(rps float64, burst int) *ratelimit.Limiter {
	return ratelimit.New(config.RateLimitConfig{Enabled: true, RPS: rps, Burst: burst, PerTool: true, ToolRPS: 1000, ToolBurst: 1000})
}

// The cap sits in front of the per-tool limiter, which reads the body itself.
func TestRequestBodyLimitBeforePerToolLimit(t *testing.T) {
	up, rec := bodyCountingUpstream(t)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxRequestBytes: reqLimit})
	h := chain(gw, newRL(1000, 1000))

	src := &countingReader{r: io.LimitReader(zeros{}, 1<<30)}
	req := httptest.NewRequest(http.MethodPost, "/mcp/up/", src)
	req.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	checkTooLarge(t, w, read)
	if n := src.n.Load(); n > reqLimit+4096 {
		t.Errorf("read %d bytes", n)
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(callBody(t, reqLimit))))
	if w.Code != http.StatusOK || rec.bytes.Load() != reqLimit {
		t.Fatalf("exact limit through the chain: %d, upstream got %d bytes", w.Code, rec.bytes.Load())
	}
}

// A request over the global rate limit is refused before its body is read.
func TestGlobalRateLimitBeforeBodyRead(t *testing.T) {
	up, _ := bodyCountingUpstream(t)
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxRequestBytes: reqLimit})
	h := chain(gw, newRL(0.001, 1))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(callBody(t, 100)))) // spends the token

	src := &countingReader{r: io.LimitReader(zeros{}, 1<<20)}
	req := httptest.NewRequest(http.MethodPost, "/mcp/up/", src)
	req.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", w.Code)
	}
	if n := src.n.Load(); n != 0 {
		t.Errorf("read %d body bytes of a rate-limited request", n)
	}
}

// An oversized request costs a global token, so spamming them gets throttled.
func TestOversizedRequestsCostRateLimitTokens(t *testing.T) {
	up, _ := bodyCountingUpstream(t)
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxRequestBytes: reqLimit})
	h := chain(gw, newRL(0.001, 3))
	var codes []int
	for i := 0; i < 5; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp/up/", strings.NewReader(callBody(t, reqLimit+1))))
		codes = append(codes, w.Code)
	}
	want := []int{413, 413, 413, 429, 429}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf("statuses = %v, want %v", codes, want)
		}
	}
}

// The audit entry never carries a client-chosen server name.
func TestRequestTooLargeAuditServerName(t *testing.T) {
	up, _ := bodyCountingUpstream(t)
	gw, read := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, &config.LimitsConfig{MaxRequestBytes: reqLimit})
	h := gw.LimitRequestBody(gw)
	for path, want := range map[string]string{"/mcp/up/": "up", "/mcp/evil%0Aname/": "", "/mcp/nope": ""} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, strings.NewReader(callBody(t, reqLimit+1))))
		if got := lastAudit(t, read)["server"]; got != want {
			t.Errorf("%s: audit server = %q, want %q", path, got, want)
		}
	}
}

type failingReader struct{ sent bool }

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		return copy(p, `{"jsonrpc":"2.0","id":1,"met`), nil
	}
	return 0, io.ErrUnexpectedEOF
}

// A body that breaks part-way is answered 400 and never handed on.
func TestRequestBodyReadErrorNotForwarded(t *testing.T) {
	up, rec := bodyCountingUpstream(t)
	gw, _ := limitGateway(t, config.ServerConfig{URL: up.URL, Transport: "http"}, nil, nil)
	reached := false
	h := gw.LimitRequestBody(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	req := httptest.NewRequest(http.MethodPost, "/mcp/up/", &failingReader{})
	req.ContentLength = -1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "failed to read request body") {
		t.Fatalf("status %d body %s", w.Code, w.Body)
	}
	if reached || rec.hits.Load() != 0 {
		t.Fatal("a half-read body was passed on")
	}
}

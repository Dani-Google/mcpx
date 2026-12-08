package proxy_test

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// silentBackend reads each request and then never answers. It lets go when
// the gateway gives up on the request (or the test ends), and reports that on
// gaveUp.
func silentBackend(t *testing.T) (url string, gaveUp <-chan struct{}) {
	t.Helper()
	ch := make(chan struct{}, 16)
	stop := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
			ch <- struct{}{}
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); ts.Close() })
	return ts.URL, ch
}

// timeoutGateway serves one server named "h" on a real listener, with a
// circuit breaker that opens after two failures.
func timeoutGateway(t *testing.T, sc config.ServerConfig, insp *config.InspectionConfig) (front string, mc *metrics.Collector) {
	t.Helper()
	cfg := &config.Config{Servers: []config.ServerConfig{sc}, Inspection: insp}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	mc = metrics.New()
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2}, true)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), mc, nil)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	ts := httptest.NewServer(gw)
	t.Cleanup(ts.Close)
	return ts.URL, mc
}

type rpcReply struct {
	ID    json.RawMessage `json:"id"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// answer is what a client saw: a status and body, or err when the connection
// was cut before the reply was complete.
type answer struct {
	status int
	cache  string // X-Mcpx-Cache
	raw    string
	err    error
	took   time.Duration
}

// send makes one request and gives up after 6 seconds, far longer than any
// timeout in these tests.
func send(t *testing.T, method, url, accept, body string) answer {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", accept)
	start := time.Now()
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return answer{err: err, took: time.Since(start)}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return answer{status: resp.StatusCode, cache: resp.Header.Get(proxy.CacheHeader), raw: string(b), err: err, took: time.Since(start)}
}

// do is send for a request that must get a complete answer.
func do(t *testing.T, method, url, accept, body string) (status int, raw string, took time.Duration) {
	t.Helper()
	a := send(t, method, url, accept, body)
	if a.err != nil {
		t.Fatalf("no answer from the gateway after %v: %v", a.took.Round(time.Millisecond), a.err)
	}
	return a.status, a.raw, a.took
}

func metricsBody(t *testing.T, mc *metrics.Collector) string {
	t.Helper()
	w := httptest.NewRecorder()
	mc.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
}

// #182: an http backend that takes the request and never answers held the
// client's request open for as long as the client cared to wait.
// request_timeout was accepted for http servers and ignored.
func TestSilentHTTPBackendIsCutOffAtRequestTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond
	const call = `{"jsonrpc":"2.0","id":"req-9","method":"tools/call","params":{"name":"x","arguments":{}}}`

	for _, transport := range []string{"http", "sse"} {
		for _, accept := range []string{"application/json", "application/json, text/event-stream"} {
			t.Run(transport+" "+accept, func(t *testing.T) {
				backend, gaveUp := silentBackend(t)
				front, mc := timeoutGateway(t, config.ServerConfig{
					Name: "h", Transport: transport, URL: backend, RequestTimeout: config.Duration(timeout),
				}, nil)

				status, raw, took := do(t, http.MethodPost, front+"/mcp/h", accept, call)
				if took < timeout || took > timeout+3*time.Second {
					t.Fatalf("answered after %v, want shortly after %v", took, timeout)
				}
				if status != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502: %s", status, raw)
				}
				var reply rpcReply
				if err := json.Unmarshal([]byte(raw), &reply); err != nil || reply.Error == nil {
					t.Fatalf("want a JSON-RPC error, got %q (%v)", raw, err)
				}
				if string(reply.ID) != `"req-9"` || reply.Error.Code != -32000 {
					t.Fatalf("id = %s, code = %d", reply.ID, reply.Error.Code)
				}
				for _, want := range []string{`no reply from server "h" within 300ms`, "request_timeout"} {
					if !strings.Contains(reply.Error.Message, want) {
						t.Fatalf("message %q lacks %q", reply.Error.Message, want)
					}
				}
				// The gateway must let go of the backend request too.
				select {
				case <-gaveUp:
				case <-time.After(3 * time.Second):
					t.Fatal("the backend request is still open after the timeout")
				}

				// Counted as a backend failure: the second one opens the breaker.
				do(t, http.MethodPost, front+"/mcp/h", accept, call)
				status, raw, _ = do(t, http.MethodPost, front+"/mcp/h", accept, call)
				if status != http.StatusServiceUnavailable {
					t.Fatalf("third call: status %d, want 503 (circuit open): %s", status, raw)
				}
				if body := metricsBody(t, mc); !strings.Contains(body, "mcpx_breaker_trips_total 1") {
					t.Fatal("breaker trip not counted")
				}
			})
		}
	}
}

// A request that is not a JSON-RPC message (a GET that opens a stream) has no
// id to answer, so it gets the plain error envelope.
func TestSilentHTTPBackendGETGetsPlainError(t *testing.T) {
	backend, _ := silentBackend(t)
	front, _ := timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(300 * time.Millisecond),
	}, nil)
	status, raw, took := do(t, http.MethodGet, front+"/mcp/h", "text/event-stream", "")
	if status != http.StatusBadGateway || took > 4*time.Second {
		t.Fatalf("status %d after %v: %s", status, took, raw)
	}
	var env struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil || env.Error.Code != "upstream_error" ||
		!strings.Contains(env.Error.Message, `no reply from server "h" within 300ms`) {
		t.Fatalf("envelope = %q (%v)", raw, err)
	}
}

// request_timeout does not limit an event stream. One that started in time
// stays open long after the timeout has passed, whether it was opened by a
// POST or a GET.
func TestStreamOutlivesRequestTimeout(t *testing.T) {
	const timeout = 500 * time.Millisecond
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(3 * timeout)
		io.WriteString(w, "data: two\n\n")
	}))
	t.Cleanup(backend.Close)

	for _, tc := range []struct{ name, method, body string }{
		{"POST", http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"watch"}}`},
		{"GET", http.MethodGet, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			front, _ := timeoutGateway(t, config.ServerConfig{
				Name: "h", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(timeout),
			}, nil)
			req, _ := http.NewRequest(tc.method, front+"/mcp/h", strings.NewReader(tc.body))
			req.Header.Set("Accept", "application/json, text/event-stream")
			start := time.Now()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var events []string
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if l := sc.Text(); l != "" {
					events = append(events, l)
				}
			}
			if err := sc.Err(); err != nil {
				t.Fatalf("stream cut after %v: %v (got %q)", time.Since(start).Round(time.Millisecond), err, events)
			}
			if len(events) != 2 || events[1] != "data: two" {
				t.Fatalf("events = %q, want both", events)
			}
			if took := time.Since(start); took < 3*timeout {
				t.Fatalf("stream ended after %v, before the backend finished", took)
			}
		})
	}
}

// stallingBackend sends the response headers and the first half of a JSON
// reply at once, and the rest only after rest (never, when rest is 0).
func stallingBackend(t *testing.T, rest time.Duration) (url string, calls *atomic.Int32) {
	t.Helper()
	calls = new(atomic.Int32)
	stop := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,`)
		w.(http.Flusher).Flush()
		var wait <-chan time.Time
		if rest > 0 {
			wait = time.After(rest)
		}
		select {
		case <-wait:
			io.WriteString(w, `"result":{"ok":true}}`)
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); ts.Close() })
	return ts.URL, calls
}

// A plain JSON reply is bounded as a whole: a backend that sends its headers
// in time and then stops in the middle of the body does not hold the request
// either. The status line is already with the client by then, so the gateway
// can only cut the connection. It counts as a backend failure.
func TestStalledJSONBodyIsCutOffAtRequestTimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`
	backend, _ := stallingBackend(t, 0)
	front, mc := timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(timeout),
	}, nil)

	for i := 0; i < 2; i++ {
		a := send(t, http.MethodPost, front+"/mcp/h", "application/json, text/event-stream", call)
		if a.took < timeout || a.took > timeout+3*time.Second {
			t.Fatalf("request ended after %v (err %v), want shortly after %v", a.took, a.err, timeout)
		}
		if a.err == nil {
			t.Fatalf("got a complete reply from a backend that never finished: %d %q", a.status, a.raw)
		}
	}
	// Two stalled bodies are two failures: the circuit is open now.
	if status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", call); status != http.StatusServiceUnavailable {
		t.Fatalf("third call: status %d, want 503 (circuit open): %s", status, raw)
	}
	if body := metricsBody(t, mc); !strings.Contains(body, "mcpx_breaker_trips_total 1") {
		t.Fatal("breaker trip not counted")
	}
}

// A backend that sends only its response headers in time, and no byte of the
// body, is answered like one that sends nothing: nothing has gone to the
// client yet, so it gets the 502 JSON-RPC error.
func TestHeadersWithoutBodyGets502(t *testing.T) {
	const timeout = 300 * time.Millisecond
	stop := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); backend.Close() })
	front, _ := timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(timeout),
	}, nil)
	const call = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"x"}}`
	for i := 0; i < 2; i++ {
		status, raw, took := do(t, http.MethodPost, front+"/mcp/h", "application/json, text/event-stream", call)
		var reply rpcReply
		if err := json.Unmarshal([]byte(raw), &reply); err != nil || status != http.StatusBadGateway || reply.Error == nil ||
			string(reply.ID) != "4" || !strings.Contains(reply.Error.Message, `reply from server "h" was not complete within 300ms (request_timeout)`) {
			t.Fatalf("status %d, reply %q (%v)", status, raw, err)
		}
		if took < timeout || took > timeout+3*time.Second {
			t.Fatalf("answered after %v, want shortly after %v", took, timeout)
		}
	}
	if status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", call); status != http.StatusServiceUnavailable {
		t.Fatalf("third call: status %d, want 503 (circuit open): %s", status, raw)
	}
}

// With inspection.dlp the gateway reads the whole reply before it writes
// anything, so a body that stalls is answered with the 502 JSON-RPC error.
func TestStalledJSONBodyReadWholeGets502(t *testing.T) {
	const timeout = 300 * time.Millisecond
	backend, _ := stallingBackend(t, 0)
	front, _ := timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(timeout),
	}, &config.InspectionConfig{DLP: &config.DLPConfig{Results: "block"}})
	status, raw, took := do(t, http.MethodPost, front+"/mcp/h", "application/json",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`)
	if status != http.StatusBadGateway || took > timeout+3*time.Second {
		t.Fatalf("status %d after %v: %s", status, took, raw)
	}
	var reply rpcReply
	if err := json.Unmarshal([]byte(raw), &reply); err != nil || reply.Error == nil ||
		!strings.Contains(reply.Error.Message, `reply from server "h" was not complete within 300ms (request_timeout)`) {
		t.Fatalf("reply = %q (%v)", raw, err)
	}
}

// A reply inside the timeout is delivered, with inspection on as well (the
// gateway then reads the body before it writes), and so is a body that
// arrives in two parts inside the timeout.
func TestReplyWithinRequestTimeoutIsDelivered(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
	}))
	t.Cleanup(backend.Close)
	for name, insp := range map[string]*config.InspectionConfig{"plain": nil, "inspected": {FilterToolsList: true}} {
		t.Run(name, func(t *testing.T) {
			front, _ := timeoutGateway(t, config.ServerConfig{
				Name: "h", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(5 * time.Second),
			}, insp)
			status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", listBody)
			if status != http.StatusOK || !strings.Contains(raw, `"tools":[]`) {
				t.Fatalf("status %d, body %q", status, raw)
			}
		})
	}
	t.Run("body in two parts", func(t *testing.T) {
		slow, _ := stallingBackend(t, 200*time.Millisecond)
		front, _ := timeoutGateway(t, config.ServerConfig{
			Name: "h", Transport: "http", URL: slow, RequestTimeout: config.Duration(5 * time.Second),
		}, nil)
		status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json",
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`)
		if status != http.StatusOK || raw != `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}` {
			t.Fatalf("status %d, body %q", status, raw)
		}
	})
}

// The case added to #182 from the #207 review. With the response cache on, a
// request that waits for another request making the same call (a follower)
// is handed that request's reply and keeps its own write deadline. An http
// backend had no time limit, so the reply could be handed over long after
// request_timeout, and after the follower's deadline: the follower then got
// an empty reply although the first request got 200.
//
// A shared reply now always comes from a call that finished inside
// request_timeout, so it reaches the follower inside its deadline (which is
// never less than request_timeout plus 30s from when it arrived). Here the
// backend takes three times the timeout, as a whole reply or as a body that
// stalls after the headers.
func TestCacheFollowerNeverGetsAReplyOlderThanRequestTimeout(t *testing.T) {
	const timeout = 400 * time.Millisecond
	for name, backend := range map[string]func(*testing.T, time.Duration) (string, *atomic.Int32){"late reply": lateBackend, "stalled body": stallingBackend} {
		t.Run(name, func(t *testing.T) {
			url, calls := backend(t, 3*timeout)
			gw, _ := cacheDeadlineGateway(t, url, timeout, nil)
			front := httptest.NewServer(gw)
			t.Cleanup(front.Close)

			var wg sync.WaitGroup
			answers := make([]answer, 2)
			launch := func(i int) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					answers[i] = send(t, http.MethodPost, front.URL+"/mcp/up", "application/json, text/event-stream", searchCall)
				}()
			}
			launch(0)
			waitFor(t, "the leader to reach the backend", func() bool { return calls.Load() == 1 })
			launch(1)
			wg.Wait()

			for i, a := range answers {
				t.Logf("request %d: status %d cache %q err %v after %v", i, a.status, a.cache, a.err, a.took.Round(time.Millisecond))
				if a.cache == "hit" {
					t.Errorf("request %d was handed a reply that took %v, request_timeout is %v", i, a.took.Round(time.Millisecond), timeout)
				}
				if a.status == http.StatusOK && a.err == nil {
					t.Errorf("request %d got 200 from a backend slower than request_timeout", i)
				}
				// The leader is cut at the timeout; the follower then makes
				// its own call, which is cut at the timeout again.
				if a.took > 2*timeout+3*time.Second {
					t.Errorf("request %d ended after %v", i, a.took)
				}
			}
		})
	}
}

// The other side: a leader that finishes inside request_timeout shares its
// reply, and the follower gets it.
func TestCacheFollowerGetsSharedReplyWithinRequestTimeout(t *testing.T) {
	url, calls := lateBackend(t, 300*time.Millisecond)
	gw, _ := cacheDeadlineGateway(t, url, 5*time.Second, nil)
	front := httptest.NewServer(gw)
	t.Cleanup(front.Close)

	var wg sync.WaitGroup
	answers := make([]answer, 2)
	launch := func(i int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = send(t, http.MethodPost, front.URL+"/mcp/up", "application/json", searchCall)
		}()
	}
	launch(0)
	waitFor(t, "the leader to reach the backend", func() bool { return calls.Load() == 1 })
	launch(1)
	wg.Wait()
	hits := 0
	for i, a := range answers {
		if a.err != nil || a.status != http.StatusOK || !strings.Contains(a.raw, `"slept":true`) {
			t.Fatalf("request %d: status %d, err %v, body %q", i, a.status, a.err, a.raw)
		}
		if a.cache == "hit" {
			hits++
		}
	}
	if hits != 1 || calls.Load() != 1 {
		t.Fatalf("%d of 2 requests were cache hits and the backend was called %d times, want 1 and 1", hits, calls.Load())
	}
}

// lateBackend answers every request with a whole JSON-RPC result after
// delay, and counts the requests it was sent.
func lateBackend(t *testing.T, delay time.Duration) (url string, calls *atomic.Int32) {
	t.Helper()
	calls = new(atomic.Int32)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.Copy(io.Discard, r.Body)
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"slept":true}}`)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, calls
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

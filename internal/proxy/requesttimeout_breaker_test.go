package proxy_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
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

const breakerCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`

// cooldownGateway serves cfg's servers on a real listener with a circuit
// breaker that opens after two failures and probes again after cooldown.
func cooldownGateway(t *testing.T, cfg *config.Config, cooldown time.Duration) string {
	t.Helper()
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	bm := breaker.NewManager(breaker.Config{FailureThreshold: 2, Cooldown: cooldown}, true)
	gw, err := proxy.New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), bm, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(gw)
	t.Cleanup(front.Close)
	return front.URL
}

func httpServerConfig(url string, timeout time.Duration) *config.Config {
	return &config.Config{Servers: []config.ServerConfig{{
		Name: "h", Transport: "http", URL: url, RequestTimeout: config.Duration(timeout),
	}}}
}

// A reply with a 5xx status whose body then stalls is one failed request and
// counts as one failure: the status is counted when the headers arrive, and
// the body timeout must not count it again. With a threshold of two, one such
// request must leave the circuit closed.
func TestServerErrorWithStalledBodyCountsOnce(t *testing.T) {
	var stall atomic.Bool
	stall.Store(true)
	stop := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if !stall.Load() {
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `{"error":`)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); be.Close() })
	front := cooldownGateway(t, httpServerConfig(be.URL, 300*time.Millisecond), time.Minute)

	a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	if a.err == nil || a.status != http.StatusInternalServerError {
		// The status went out; the body never finishes, so the reply is cut.
		t.Fatalf("stalled 500: status %d, err %v, body %q", a.status, a.err, a.raw)
	}
	stall.Store(false)
	if status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); status != http.StatusOK {
		t.Fatalf("one failed request opened a circuit with failure_threshold 2: next request got %d %s", status, raw)
	}
}

// A reply cut because it grew past limits.max_response_bytes is a backend
// failure, and no success is counted for it: a backend whose replies are
// always too large opens the circuit.
func TestRepliesCutForSizeOpenTheCircuit(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.(http.Flusher).Flush() // chunked: the length is not known up front
		io.WriteString(w, strings.Repeat("x", 4096))
	}))
	t.Cleanup(be.Close)
	cfg := httpServerConfig(be.URL, 0)
	cfg.Limits = &config.LimitsConfig{MaxResponseBytes: 1024}
	front := cooldownGateway(t, cfg, time.Minute)

	var got []int
	for i := 0; i < 4; i++ {
		got = append(got, send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall).status)
	}
	if got[3] != http.StatusServiceUnavailable {
		t.Fatalf("four replies cut for size with failure_threshold 2 left the circuit closed: statuses %v", got)
	}
}

// With inspection.tool_results: warn the gateway never blocks a reply. When
// the body of a tools/call reply stalls, it passes on what arrived and then
// the failure, so the client gets a reply that is cut off, not a 502. (In
// enforce mode, and with inspection.dlp, it gets the 502.)
func TestStalledBodyInToolResultsWarnModeIsCut(t *testing.T) {
	const timeout = 300 * time.Millisecond
	backend, _ := stallingBackend(t, 0)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`

	front, _ := timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(timeout),
	}, &config.InspectionConfig{ToolResults: "warn"})
	a := send(t, http.MethodPost, front+"/mcp/h", "application/json", call)
	if a.err == nil || a.status == http.StatusBadGateway || a.took > timeout+3*time.Second {
		t.Fatalf("warn: status %d, err %v after %v, want a cut reply: %q", a.status, a.err, a.took, a.raw)
	}

	front, _ = timeoutGateway(t, config.ServerConfig{
		Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(timeout),
	}, &config.InspectionConfig{ToolResults: "enforce"})
	status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", call)
	if status != http.StatusBadGateway || !strings.Contains(raw, "request_timeout") {
		t.Fatalf("enforce: status %d, want 502 naming request_timeout: %s", status, raw)
	}
}

// request_timeout is the total time the gateway waits for a reply that is not
// an event stream, not the longest pause in it. A body that keeps arriving in
// small parts, in JSON or any other type such as ndjson, is cut once the
// waits add up to the timeout. Only text/event-stream is treated as a stream.
func TestTrickledNonSSEReplyIsCutAtTotalRequestTimeout(t *testing.T) {
	const timeout = 400 * time.Millisecond
	for _, ct := range []string{"application/json", "application/x-ndjson"} {
		t.Run(ct, func(t *testing.T) {
			be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", ct)
				for i := 0; i < 12; i++ { // a part every 100ms: 1.2s in all
					fmt.Fprintf(w, `{"n":%d}`+"\n", i)
					w.(http.Flusher).Flush()
					select {
					case <-time.After(100 * time.Millisecond):
					case <-r.Context().Done():
						return
					}
				}
			}))
			t.Cleanup(be.Close)
			front, _ := timeoutGateway(t, config.ServerConfig{
				Name: "h", Transport: "http", URL: be.URL, RequestTimeout: config.Duration(timeout),
			}, nil)
			a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
			if a.err == nil || strings.Count(a.raw, "\n") == 12 {
				t.Fatalf("a reply that took 1.2s arrived whole with request_timeout %v: %q", timeout, a.raw)
			}
			if a.took < timeout || a.took > timeout+3*time.Second {
				t.Fatalf("cut after %v, want shortly after %v", a.took, timeout)
			}
		})
	}
}

// A backend that always stalls after its headers and first body byte. The
// request that probes the half-open circuit is recorded as a success at the
// first byte, which closes the circuit. When its body then stalls, the
// circuit must open again at once, not count the stall as the first of
// failure_threshold failures of a closed circuit and let that many more
// requests through.
func TestProbeThatStallsAfterItsFirstByteReopensCircuit(t *testing.T) {
	const timeout = 300 * time.Millisecond
	backend, calls := stallingBackend(t, 0)
	front := cooldownGateway(t, httpServerConfig(backend, timeout), 400*time.Millisecond)
	for i := 0; i < 2; i++ {
		send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	}
	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != 503 {
		t.Fatalf("circuit not open after 2 stalls: %d", a.status)
	}
	time.Sleep(450 * time.Millisecond)
	before := calls.Load()
	p := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall) // probe: stalls, cut at 300ms
	t.Logf("probe: status %d err %v took %v", p.status, p.err, p.took)
	// The probe failed (body stalled). The circuit must be open again.
	var wg sync.WaitGroup
	var refused atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status == 503 {
				refused.Add(1)
			}
		}()
	}
	wg.Wait()
	reached := calls.Load() - before - 1
	if reached > 0 {
		t.Errorf("after a FAILED half-open probe, %d of 20 requests were let through to the stalling backend (each held %v); %d refused", reached, timeout, refused.Load())
	}
}

type modeBackend struct {
	mode  atomic.Value // "500", "reset", "ok", "big500"
	calls atomic.Int32
}

func newModeBackend(t *testing.T) (*modeBackend, string) {
	mb := &modeBackend{}
	mb.mode.Store("500")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mb.calls.Add(1)
		switch mb.mode.Load().(string) {
		case "500":
			w.WriteHeader(500)
		case "reset":
			c, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n")
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
			c.Close()
		case "big500":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(500)
			w.(http.Flusher).Flush()
			io.WriteString(w, strings.Repeat("x", 4096))
		default:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`)
		}
	}))
	t.Cleanup(ts.Close)
	return mb, ts.URL
}

// The probe counts as a success once the first byte of its body is in, not on
// headers alone: a backend that sends headers and then resets the connection
// has failed its probe, and the circuit stays open.
func TestProbeWithHeadersThenResetKeepsCircuitOpen(t *testing.T) {
	mb, url := newModeBackend(t)
	front := cooldownGateway(t, httpServerConfig(url, 2*time.Second), 300*time.Millisecond)
	for i := 0; i < 2; i++ {
		send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	}
	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != 503 {
		t.Fatalf("circuit not open: %d", a.status)
	}
	time.Sleep(350 * time.Millisecond)
	mb.mode.Store("reset")
	p := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	t.Logf("probe: status %d err %v", p.status, p.err)
	mb.mode.Store("500")
	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != 503 {
		t.Errorf("probe got headers and a reset, no body byte, yet the circuit closed: next request reached the backend (status %d)", a.status)
	}
}

// A 5xx reply that is also cut for its size is one failed request and counts
// once.
func TestServerErrorCutForSizeCountsOnce(t *testing.T) {
	mb, url := newModeBackend(t)
	mb.mode.Store("big500")
	cfg := httpServerConfig(url, 2*time.Second)
	cfg.Limits = &config.LimitsConfig{MaxResponseBytes: 1024}
	front := cooldownGateway(t, cfg, time.Minute)
	send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	mb.mode.Store("ok")
	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != 200 {
		t.Errorf("ONE failed request (500 + over size limit) opened a circuit with failure_threshold 2: next got %d", a.status)
	}
}

// A reply whose client leaves in the middle of the body counts neither as a
// success nor as a failure. The gateway cannot tell a good reply that was
// abandoned from one the client gave up on because it had stalled, and
// counting it as a success would let impatient clients keep the circuit of a
// dead backend closed (see TestImpatientClientsDoNotKeepCircuitClosed). The
// price, pinned here: a good reply that is abandoned does not clear the
// failure count, so a 500 before it and a 500 after it open a circuit with
// failure_threshold 2.
func TestClientLeavingMidBodyCountsNeitherWay(t *testing.T) {
	var mode atomic.Int32 // 0: 500, 1: a large good reply, 2: a small good reply
	big := `{"jsonrpc":"2.0","id":7,"result":{"pad":"` + strings.Repeat("x", 8<<20) + `"}}`
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusInternalServerError)
		case 1:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, big)
		default:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`)
		}
	}))
	t.Cleanup(be.Close)
	front := cooldownGateway(t, httpServerConfig(be.URL, 5*time.Second), time.Minute)

	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != http.StatusInternalServerError {
		t.Fatalf("first request: %d", a.status)
	}
	mode.Store(1)
	host := strings.TrimPrefix(front, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /mcp/h HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", host, len(breakerCall), breakerCall)
	line, _ := bufio.NewReader(conn).ReadString('\n')
	conn.Close() // the client leaves with most of the body unread
	if !strings.Contains(line, "200") {
		t.Fatalf("status line %q", line)
	}
	mode.Store(0)
	// The gateway notices the closed connection on a later write; give the
	// request time to end before the next failure is counted.
	time.Sleep(300 * time.Millisecond)
	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != http.StatusInternalServerError {
		t.Fatalf("third request: %d", a.status)
	}
	mode.Store(2)
	if status, raw, _ := do(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); status != http.StatusServiceUnavailable {
		t.Fatalf("500, a good reply whose client left, 500: next request got %d, want 503 (the abandoned reply counts neither way): %s", status, raw)
	}
}

// partialBackend never finishes a reply. mode says how far it gets: "headers"
// sends only the response headers, "byte" the headers and the first byte of
// the body, "silent" nothing. It counts the requests that reach it.
func partialBackend(t *testing.T, mode *atomic.Value) (string, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	stop := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		n.Add(1)
		if m := mode.Load().(string); m != "silent" {
			w.Header().Set("Content-Type", "application/json")
			if m == "byte" {
				io.WriteString(w, "{")
			}
			w.(http.Flusher).Flush()
		}
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); be.Close() })
	return be.URL, &n
}

// postFor posts one call and gives up after d, like a client with its own
// timeout. It returns the status, 0 when the client gave up first.
func postFor(url string, d time.Duration) int {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/mcp/h", strings.NewReader(breakerCall))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// A backend that never finishes a reply must open the circuit even when
// every second client gives up before request_timeout. A client that leaves
// a stalled reply must not count as a success: it would clear the failure
// count each time, and the patient clients in between would never be two
// failures in a row.
func TestImpatientClientsDoNotKeepCircuitClosed(t *testing.T) {
	for _, m := range []string{"headers", "byte"} {
		t.Run(m, func(t *testing.T) {
			var mode atomic.Value
			mode.Store(m)
			url, hits := partialBackend(t, &mode)
			front := cooldownGateway(t, httpServerConfig(url, 300*time.Millisecond), time.Minute)
			var got []int
			for i := 0; i < 6; i++ {
				d := 3 * time.Second // waits for the gateway's answer
				if i%2 == 1 {
					d = 100 * time.Millisecond // gives up first
				}
				got = append(got, postFor(front, d))
				time.Sleep(50 * time.Millisecond)
			}
			// Requests 0 and 2 run into request_timeout: two failures, with
			// the client that left in between counting neither way. From
			// then on the circuit is open.
			if got[4] != http.StatusServiceUnavailable || hits.Load() > 4 {
				t.Fatalf("statuses %v, %d requests reached the backend: the circuit (failure_threshold 2) did not open", got, hits.Load())
			}
		})
	}
}

// The request that probes a half-open circuit has to have an outcome, or the
// circuit would stay half-open. When its client leaves after the backend's
// headers but before the first byte of the body, the probe has failed: the
// circuit opens again and the next request is refused.
func TestProbeWhoseClientLeavesBeforeFirstByteFails(t *testing.T) {
	var mode atomic.Value
	mode.Store("silent")
	url, hits := partialBackend(t, &mode)
	front := cooldownGateway(t, httpServerConfig(url, 300*time.Millisecond), 400*time.Millisecond)
	postFor(front, time.Second)
	postFor(front, time.Second) // two timeouts: open
	time.Sleep(450 * time.Millisecond)
	mode.Store("headers")
	before := hits.Load()
	postFor(front, 100*time.Millisecond) // the probe; its client leaves
	time.Sleep(100 * time.Millisecond)
	if got := postFor(front, time.Second); got != http.StatusServiceUnavailable || hits.Load() != before+1 {
		t.Fatalf("after a probe whose client left before the first body byte: next request got %d, %d requests reached the backend after the cooldown; want 503 and 1", got, hits.Load()-before)
	}
}

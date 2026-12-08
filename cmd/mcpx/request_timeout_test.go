package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// hungBackend reads each request and never answers. started gets a value for
// every request it has read.
func hungBackend(t *testing.T) (url string, started <-chan struct{}) {
	t.Helper()
	ch := make(chan struct{}, 16)
	stop := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		ch <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(func() { close(stop); ts.Close() })
	return ts.URL, ch
}

type hungResult struct {
	status int
	body   string
	err    error
}

// callHung posts one tools/call to the gateway at base and reports what came
// back.
func callHung(base, server string) <-chan hungResult {
	out := make(chan hungResult, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, base+"/mcp/"+server,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err != nil {
			out <- hungResult{err: err}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		out <- hungResult{status: resp.StatusCode, body: string(b)}
	}()
	return out
}

// gatewayServer runs the handler main builds for one http server "h" on a
// real http.Server, the way main does. It returns the server, the function
// that cancels the context of its requests, and its base URL.
func gatewayServer(t *testing.T, backend string, requestTimeout time.Duration) (*http.Server, context.CancelFunc, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := testHandler(t, &config.Config{
		Listen: ln.Addr().String(),
		Servers: []config.ServerConfig{{
			Name: "h", Transport: "http", URL: backend, RequestTimeout: config.Duration(requestTimeout),
		}},
	})
	requestsCtx, cancelRequests := context.WithCancel(context.Background())
	srv := &http.Server{Handler: h, WriteTimeout: 60 * time.Second,
		BaseContext: func(net.Listener) context.Context { return requestsCtx }}
	go srv.Serve(ln)
	t.Cleanup(func() { cancelRequests(); srv.Close() })
	return srv, cancelRequests, "http://" + ln.Addr().String()
}

// #182: a request waiting on an http backend that never answers kept a
// graceful shutdown from finishing, so it ran into its time limit
// ("shutdown error: context deadline exceeded"). With request_timeout the
// request ends by itself and the shutdown is clean. The 3s limit here stands
// in for main's 10s.
func TestShutdownWithHungHTTPBackendFinishes(t *testing.T) {
	backend, started := hungBackend(t)
	srv, _, base := gatewayServer(t, backend, 300*time.Millisecond)
	res := callHung(base, "h")
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	begin := time.Now()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown after %v: %v", time.Since(begin).Round(time.Millisecond), err)
	}
	if r := <-res; r.err != nil || r.status != http.StatusBadGateway || !strings.Contains(r.body, "request_timeout") {
		t.Fatalf("the open request got status %d, err %v: %s", r.status, r.err, r.body)
	}
}

// With the default request_timeout of 30s the request above would still be
// open when the shutdown limit passes. shutdownServer ends the requests that
// are still open after a grace period, so the shutdown is clean and the
// client gets an answer instead of a dropped connection. The 300ms grace and
// 3s limit stand in for main's 9s and 10s.
func TestShutdownEndsRequestsStillWaitingForABackend(t *testing.T) {
	backend, started := hungBackend(t)
	srv, cancelRequests, base := gatewayServer(t, backend, 0)
	res := callHung(base, "h")
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const grace = 300 * time.Millisecond
	begin := time.Now()
	if err := shutdownServer(ctx, srv, cancelRequests, grace); err != nil {
		t.Fatalf("shutdown after %v: %v", time.Since(begin).Round(time.Millisecond), err)
	}
	if d := time.Since(begin); d < grace {
		t.Fatalf("shutdown returned after %v: the open request did not get its %v", d, grace)
	}
	if r := <-res; r.err != nil || r.status != http.StatusBadGateway {
		t.Fatalf("the open request got status %d, err %v: %s", r.status, r.err, r.body)
	}
}

// A request that finishes inside the grace period is not disturbed by a
// shutdown.
func TestShutdownLetsARequestFinish(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer backend.Close()
	srv, cancelRequests, base := gatewayServer(t, backend.URL, 0)
	res := callHung(base, "h")
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- shutdownServer(ctx, srv, cancelRequests, 5*time.Second) }()
	close(release)
	if r := <-res; r.err != nil || r.status != http.StatusOK || !strings.Contains(r.body, `"ok":true`) {
		t.Fatalf("status %d, err %v: %s", r.status, r.err, r.body)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A request that needs 7 seconds when the shutdown begins still gets its
// answer: before open requests were ended at all, a shutdown waited its full
// 10 seconds for them, and ending them must not take that away. They are
// ended only shortly before the limit, late enough for this request and early
// enough that the 502 for one that is still waiting can be written. This uses
// main's own limit and grace, so it takes 7 seconds.
func TestShutdownLetsASevenSecondRequestFinish(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 7 seconds")
	}
	started := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-time.After(7 * time.Second):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer backend.Close()
	srv, cancelRequests, base := gatewayServer(t, backend.URL, 0)
	res := callHung(base, "h")
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), shutdownLimit)
	defer cancel()
	begin := time.Now()
	err := shutdownServer(ctx, srv, cancelRequests, shutdownGrace)
	if r := <-res; r.err != nil || r.status != http.StatusOK || !strings.Contains(r.body, `"ok":true`) {
		t.Fatalf("a 7s request open at shutdown got status %d, err %v after %v: %s", r.status, r.err, time.Since(begin).Round(time.Millisecond), r.body)
	}
	if err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if shutdownGrace >= shutdownLimit || shutdownLimit-shutdownGrace < time.Second {
		t.Fatalf("grace %v leaves less than a second of the %v limit to answer the requests it ends", shutdownGrace, shutdownLimit)
	}
}

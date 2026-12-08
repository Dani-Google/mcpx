package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// An http or sse server with no request_timeout gets the same 30s default as
// a stdio server, and a configured value is used as it is. Waiting 30s in a
// test is no use, so this reads the time the watch was started with at the
// point where the request leaves for the backend.
func TestHTTPRequestTimeoutDefaultsTo30s(t *testing.T) {
	cfg := &config.Config{Servers: []config.ServerConfig{
		{Name: "unset", Transport: "http", URL: "http://backend.invalid"},
		{Name: "sse-unset", Transport: "sse", URL: "http://backend.invalid"},
		{Name: "set", Transport: "http", URL: "http://backend.invalid", RequestTimeout: config.Duration(7 * time.Second)},
	}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]time.Duration{"unset": 30 * time.Second, "sse-unset": 30 * time.Second, "set": 7 * time.Second} {
		var got time.Duration
		var cancellable bool
		gw.servers[name].Proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			info, _ := r.Context().Value(ctxKeyReqInfo).(*reqInfo)
			if info != nil && info.reply != nil {
				got = info.reply.timeout
			}
			cancellable = r.Context().Done() != nil
			return &http.Response{
				StatusCode: http.StatusOK, Request: r,
				Header: http.Header{"Content-Type": {"application/json"}},
				Body:   io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{}}`)),
			}, nil
		})
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp/"+name,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", name, w.Code, w.Body.String())
		}
		if got != want || !cancellable {
			t.Errorf("%s: backend request watched for %v (cancellable %v), want %v", name, got, cancellable, want)
		}
	}
}

// An openapi server sits behind the same reverse proxy as an http server but
// is not put under the watch: it applies request_timeout itself, to its call
// to the REST API, and answers with its own error.
func TestOpenAPIServerIsNotWatched(t *testing.T) {
	spec := filepath.Join(t.TempDir(), "api.json")
	if err := os.WriteFile(spec, []byte(`{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{"/x":{"get":{"operationId":"getX"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Servers: []config.ServerConfig{
		{Name: "api", Transport: "openapi", URL: "http://backend.invalid", OpenAPI: &config.OpenAPIConfig{Spec: spec}, RequestTimeout: config.Duration(time.Second)},
		{Name: "h", Transport: "http", URL: "http://backend.invalid", RequestTimeout: config.Duration(time.Second)},
	}}
	al, err := audit.New(config.AuditConfig{})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(cfg, policy.New(cfg.Servers, nil), al, integrity.NewStore(integrity.ModeOff), nil, stdio.NewManager(), metrics.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"api": false, "h": true} {
		seen, watched := false, false
		gw.servers[name].Proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			info, _ := r.Context().Value(ctxKeyReqInfo).(*reqInfo)
			seen, watched = info != nil, info != nil && info.reply != nil
			return &http.Response{
				StatusCode: http.StatusOK, Request: r,
				Header: http.Header{"Content-Type": {"application/json"}},
				Body:   io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{}}`)),
			}, nil
		})
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mcp/"+name,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"getX"}}`)))
		if w.Code != http.StatusOK || !seen {
			t.Fatalf("%s: status %d, request seen %v: %s", name, w.Code, seen, w.Body.String())
		}
		if watched != want {
			t.Errorf("%s: under the request_timeout watch = %v, want %v", name, watched, want)
		}
	}
}

func jsonResponse(body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}
}

// If the headers arrive at the moment the time runs out, the timeout wins:
// the context is cancelled, so the body could not be read anyway.
func TestReplyWatchTimeoutWinsATie(t *testing.T) {
	info := &reqInfo{server: "h"}
	ctx, stop := awaitReply(context.Background(), info, time.Millisecond, nil)
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("context not cancelled")
	}
	resp := jsonResponse(io.NopCloser(strings.NewReader("{}")))
	defer resp.Body.Close()
	err := info.reply.started(resp)
	var nr *noReplyError
	if !errors.As(err, &nr) || nr.Error() != `no reply from server "h" within 1ms (request_timeout)` {
		t.Fatalf("started() = %v", err)
	}
	if got := noReply(ctx, context.Canceled); got == nil || got.body || noReply(context.Background(), err) != nr {
		t.Fatal("noReply did not find the timeout")
	}
	if noReply(context.Background(), context.Canceled) != nil {
		t.Fatal("a client that left is not a backend timeout")
	}
}

// An event stream is free of the timeout once its headers are in: the
// context stays alive until the request is over.
func TestReplyWatchLeavesAStreamAlone(t *testing.T) {
	info := &reqInfo{server: "h"}
	ctx, stop := awaitReply(context.Background(), info, 50*time.Millisecond, nil)
	body := io.NopCloser(strings.NewReader("data: x\n\n"))
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}}, Body: body}
	if err := info.reply.started(resp); err != nil {
		t.Fatalf("started() = %v", err)
	}
	if resp.Body != body || info.reply.watched {
		t.Fatal("a stream's body must not be watched")
	}
	time.Sleep(150 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatalf("context cancelled after the stream started: %v", context.Cause(ctx))
	}
	stop()
	if ctx.Err() == nil || noReply(ctx, ctx.Err()) != nil {
		t.Fatalf("stop must cancel without a timeout cause, got %v", context.Cause(ctx))
	}
}

// Only time spent waiting for the backend counts. A reader that takes far
// longer than the timeout between two Reads (a client that reads slowly) does
// not use it up, as long as the backend delivers at once.
func TestReplyWatchDoesNotCountTheReader(t *testing.T) {
	const timeout = 100 * time.Millisecond
	info := &reqInfo{server: "h"}
	failures := 0
	ctx, stop := awaitReply(context.Background(), info, timeout, func() { failures++ })
	defer stop()
	// Larger than the buffer started puts in front of the body, so the
	// backend is read from several times.
	want := strings.Repeat("0123456789abcdef", 1024)
	resp := jsonResponse(io.NopCloser(strings.NewReader(want)))
	defer resp.Body.Close()
	if err := info.reply.started(resp); err != nil {
		t.Fatal(err)
	}
	successes := 0
	if !info.reply.watched {
		t.Fatal("a plain reply's body must be watched")
	}
	info.reply.onBodyEnd = func() { successes++ }
	var got []byte
	buf := make([]byte, 3000)
	for {
		n, err := resp.Body.Read(buf)
		got = append(got, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read after %d bytes: %v", len(got), err)
		}
		time.Sleep(timeout / 2) // six of these: three times the timeout
	}
	if string(got) != want || ctx.Err() != nil || failures != 0 {
		t.Fatalf("got %d bytes, context %v, failures %d", len(got), context.Cause(ctx), failures)
	}
	if _, err := resp.Body.Read(buf); err != io.EOF || successes != 1 {
		t.Fatalf("a plain reply read to its end must count as one success, got %d (read again: %v)", successes, err)
	}
}

// A body that stops arriving is cut when the time that was left after the
// headers is used up, counted once as a failure, and never as a success.
func TestReplyWatchCutsAStalledBody(t *testing.T) {
	const timeout = 200 * time.Millisecond
	info := &reqInfo{server: "h"}
	failures := 0
	ctx, stop := awaitReply(context.Background(), info, timeout, func() { failures++ })
	defer stop()
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte("ab")) // then nothing
	// The backend request ends when its context is cancelled.
	go func() { <-ctx.Done(); pr.CloseWithError(context.Cause(ctx)) }()

	resp := jsonResponse(pr)
	defer resp.Body.Close()
	start := time.Now()
	if err := info.reply.started(resp); err != nil {
		t.Fatal(err)
	}
	successes := 0
	info.reply.onBodyEnd = func() { successes++ }
	_, err := io.ReadAll(resp.Body)
	var nr *noReplyError
	if !errors.As(err, &nr) || !nr.body || nr.Error() != `reply from server "h" was not complete within 200ms (request_timeout)` {
		t.Fatalf("read error = %v", err)
	}
	if d := time.Since(start); d < timeout/2 || d > timeout+3*time.Second {
		t.Fatalf("cut after %v, want about %v", d, timeout)
	}
	if _, err := resp.Body.Read(make([]byte, 1)); !errors.As(err, &nr) {
		t.Fatalf("a later read = %v, want the timeout again", err)
	}
	if failures != 1 || successes != 0 {
		t.Fatalf("failures = %d, successes = %d; want 1 and 0", failures, successes)
	}
	if got := noReply(ctx, context.Canceled); got == nil || !got.body {
		t.Fatalf("context cause = %v, want the body timeout", context.Cause(ctx))
	}
}

// The time is one budget for the whole reply: what the headers used up is
// gone for the body. With half of it spent before the headers, a body that
// stalls is cut after the other half, not after a full timeout more.
func TestReplyWatchBodyGetsOnlyWhatTheHeadersLeft(t *testing.T) {
	const timeout = time.Second
	info := &reqInfo{server: "h"}
	ctx, stop := awaitReply(context.Background(), info, timeout, nil)
	defer stop()
	start := time.Now()
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte("ab")) // then nothing
	go func() { <-ctx.Done(); pr.CloseWithError(context.Cause(ctx)) }()

	time.Sleep(timeout / 2) // the headers take half the time
	resp := jsonResponse(pr)
	defer resp.Body.Close()
	if err := info.reply.started(resp); err != nil {
		t.Fatal(err)
	}
	_, err := io.ReadAll(resp.Body)
	var nr *noReplyError
	if !errors.As(err, &nr) || !nr.body {
		t.Fatalf("read error = %v", err)
	}
	// Cut at about 1s in all. A body that got a whole timeout of its own
	// would be cut at 1.5s.
	if d := time.Since(start); d < timeout-50*time.Millisecond || d > timeout+300*time.Millisecond {
		t.Fatalf("cut %v after the request started, want about %v", d, timeout)
	}
}

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// #181 through the whole middleware chain main builds: every wrapper around
// the ResponseWriter must let the gateway reach the connection to move its
// write deadline, or a slow reply is still dropped. The server's 300ms write
// timeout stands in for the real 60s.
func TestSlowReplyThroughHandlerChain(t *testing.T) {
	const writeTimeout, replyAfter = 300 * time.Millisecond, 900 * time.Millisecond
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(replyAfter)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"slept":true}}`)
	}))
	defer backend.Close()

	h, _ := testHandler(t, &config.Config{
		Listen: "127.0.0.1:8080",
		Servers: []config.ServerConfig{{
			Name: "slow", Transport: "http", URL: backend.URL,
			RequestTimeout: config.Duration(10 * time.Second),
		}},
		Audit:     &config.AuditConfig{Enabled: true, Output: "file", Path: t.TempDir() + "/audit.log"},
		RateLimit: &config.RateLimitConfig{Enabled: true, RPS: 100, Burst: 100, PerTool: true, ToolRPS: 100, ToolBurst: 100},
	})
	gw := httptest.NewUnstartedServer(h)
	gw.Config.WriteTimeout = writeTimeout
	gw.Start()
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/slow",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow","arguments":{}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("slow reply was dropped: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"slept":true`) {
		t.Fatalf("status %d, body %q", resp.StatusCode, body)
	}
}

// deadlineWriter records SetWriteDeadline calls, which is how
// http.ResponseController reaches the connection through the wrappers.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	calls []time.Time
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.calls = append(d.calls, t)
	return nil
}

// Only a request the gateway lets through gets a longer write deadline. One
// that is refused before it (401 from auth, 429 from the rate limiter) and
// the /health, /servers and /metrics endpoints keep the server's own.
func TestWriteDeadlineOnlyForAdmittedRequests(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{}}`)
	}))
	defer backend.Close()

	token := "test-" + "token"
	h, _ := testHandler(t, &config.Config{
		Listen: "127.0.0.1:8080",
		Servers: []config.ServerConfig{{
			Name: "slow", Transport: "http", URL: backend.URL,
			RequestTimeout: config.Duration(90 * time.Second),
		}},
		Auth: &config.AuthConfig{Enabled: true, Type: "bearer", Token: token},
		// One request, then none for a long time.
		RateLimit: &config.RateLimitConfig{Enabled: true, RPS: 0.001, Burst: 1},
	})
	serve := func(method, path, auth string) (*deadlineWriter, time.Time) {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow","arguments":{}}}`)
		}
		r := httptest.NewRequest(method, path, body)
		r.Host = "127.0.0.1:8080"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json")
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		r = r.WithContext(context.WithValue(r.Context(), http.ServerContextKey, &http.Server{WriteTimeout: 60 * time.Second}))
		w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		before := time.Now()
		h.ServeHTTP(w, r)
		return w, before
	}

	// Refused by auth before the rate limiter or the gateway see it.
	if w, _ := serve(http.MethodPost, "/mcp/slow", ""); w.Code != http.StatusUnauthorized || len(w.calls) != 0 {
		t.Fatalf("no token: status %d, deadline set %d times, want 401 and 0", w.Code, len(w.calls))
	}
	// Let through: request_timeout 90s + 30s to write. This also proves the
	// recorder is reachable through every wrapper, so the zeros mean something.
	w, before := serve(http.MethodPost, "/mcp/slow", token)
	if w.Code != http.StatusOK || len(w.calls) != 1 {
		t.Fatalf("admitted: status %d, deadline set %d times, want 200 and 1: %s", w.Code, len(w.calls), w.Body.String())
	}
	if got, want := w.calls[0].Sub(before), 120*time.Second; got < want || got > want+10*time.Second {
		t.Fatalf("admitted: deadline = now+%v, want now+%v", got, want)
	}
	// The burst of one is spent.
	if w, _ := serve(http.MethodPost, "/mcp/slow", token); w.Code != http.StatusTooManyRequests || len(w.calls) != 0 {
		t.Fatalf("rate limited: status %d, deadline set %d times, want 429 and 0", w.Code, len(w.calls))
	}
	for _, path := range []string{"/health", "/servers", "/metrics"} {
		if w, _ := serve(http.MethodGet, path, token); w.Code != http.StatusOK || len(w.calls) != 0 {
			t.Fatalf("%s: status %d, deadline set %d times, want 200 and 0", path, w.Code, len(w.calls))
		}
	}
}

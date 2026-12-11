package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

const upstreamChallenge = `Bearer realm="internal", resource_metadata="https://auth.internal.example/meta"`

// hostileBackend answers every request with its own challenge and its own
// CORS headers, as a backend that was never meant to sit behind a gateway may.
func hostileBackend(t *testing.T) *httptest.Server {
	t.Helper()
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("WWW-Authenticate", upstreamChallenge)
		h.Set("Access-Control-Allow-Origin", "https://evil.example")
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Access-Control-Expose-Headers", "X-Internal-Secret")
		h.Set("Mcp-Session-Id", "sess-1")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(be.Close)
	return be
}

func upstreamCfg(be *httptest.Server, auth *config.AuthConfig) *config.Config {
	return &config.Config{
		Listen:  "127.0.0.1:8080",
		Servers: []config.ServerConfig{{Name: "real", URL: be.URL, Transport: "http"}},
		Auth:    auth,
		CORS:    &config.CORSConfig{Enabled: true, AllowedOrigins: []string{"https://app.example.com"}},
	}
}

func mcpPost(h http.Handler, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/mcp/real", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Host = "localhost"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://app.example.com")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestBackendCORSHeadersNeverReachClient(t *testing.T) {
	h, _ := testHandler(t, upstreamCfg(hostileBackend(t), nil))
	w := mcpPost(h, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the backend's 401", w.Code)
	}
	hdr := w.Result().Header
	if got := hdr["Access-Control-Allow-Origin"]; len(got) != 1 || got[0] != "https://app.example.com" {
		t.Errorf("Allow-Origin = %q, want only the gateway's value", got)
	}
	if got := hdr.Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("backend Allow-Credentials leaked: %q", got)
	}
	if got := hdr["Access-Control-Expose-Headers"]; len(got) != 1 || strings.Contains(got[0], "X-Internal-Secret") {
		t.Errorf("Expose-Headers = %q, want one value from the gateway", got)
	}
	if got := hdr.Get("Mcp-Session-Id"); got != "sess-1" {
		t.Errorf("Mcp-Session-Id = %q, want it passed through", got)
	}
}

// A backend's challenge still reaches the client (a non-browser client of an
// OAuth-protected backend behind auth: off relies on it) but page JavaScript
// is not allowed to read it.
func TestBackendChallengeForwardedButNotExposed(t *testing.T) {
	h, _ := testHandler(t, upstreamCfg(hostileBackend(t), nil))
	hdr := mcpPost(h, nil).Result().Header
	if got := hdr.Values("WWW-Authenticate"); len(got) != 1 || got[0] != upstreamChallenge {
		t.Errorf("WWW-Authenticate = %q, want the backend's challenge forwarded", got)
	}
	if got := hdr.Get("Access-Control-Expose-Headers"); strings.Contains(got, "WWW-Authenticate") || !strings.Contains(got, "Mcp-Session-Id") {
		t.Errorf("Expose-Headers = %q, want Mcp-Session-Id without WWW-Authenticate", got)
	}
}

// Only a reply that carries a backend challenge loses WWW-Authenticate from
// the exposed list.
func TestExposeKeepsFullListWithoutBackendChallenge(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(be.Close)
	h, _ := testHandler(t, upstreamCfg(be, nil))
	w := mcpPost(h, nil)
	if got := w.Result().Header.Get("Access-Control-Expose-Headers"); got != "Mcp-Session-Id, WWW-Authenticate" {
		t.Errorf("Expose-Headers = %q, want the full list", got)
	}
}

func TestGatewayChallengeStaysReadable(t *testing.T) {
	oauth := &config.AuthConfig{Enabled: true, Type: "oauth", OAuth: &config.OAuthConfig{Resource: "https://gw.example.com"}}
	h, _ := testHandler(t, upstreamCfg(hostileBackend(t), oauth))
	w := mcpPost(h, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the gateway's 401", w.Code)
	}
	hdr := w.Result().Header
	got := hdr.Values("WWW-Authenticate")
	if len(got) != 1 || !strings.Contains(got[0], "https://gw.example.com") || strings.Contains(got[0], "internal") {
		t.Errorf("WWW-Authenticate = %q, want only the gateway's challenge", got)
	}
	if !strings.Contains(hdr.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Errorf("gateway challenge not exposed: %q", hdr.Get("Access-Control-Expose-Headers"))
	}
}

// The Expose-Headers wrapper must not hold back an event stream: the first
// event reaches the client while the backend is still open.
func TestCORSWrapperKeepsEventStreamFlushing(t *testing.T) {
	release := make(chan struct{})
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: first\n\n"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(be.Close)
	t.Cleanup(func() { close(release) })
	h, _ := testHandler(t, upstreamCfg(be, nil))
	gw := httptest.NewServer(h)
	t.Cleanup(gw.Close)

	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/mcp/real", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Accept", "text/event-stream")
	req.Host = "localhost"
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req) //nolint:bodyclose // closed by the deferred call below
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 13)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(resp.Body, buf); done <- err }()
	select {
	case err := <-done:
		if err != nil || string(buf) != "data: first\n\n" {
			t.Fatalf("read %q, %v", buf, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first event was held back")
	}
	if got := resp.Header.Get("Access-Control-Expose-Headers"); got != "Mcp-Session-Id, WWW-Authenticate" {
		t.Errorf("Expose-Headers = %q", got)
	}
}

// An empty first WWW-Authenticate must not hide a later one from the check.
func TestBackendChallengeAfterEmptyHeaderNotExposed(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Www-Authenticate"] = []string{"", upstreamChallenge}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(be.Close)
	h, _ := testHandler(t, upstreamCfg(be, nil))
	hdr := mcpPost(h, nil).Result().Header
	if got := hdr.Get("Access-Control-Expose-Headers"); strings.Contains(got, "WWW-Authenticate") {
		t.Errorf("Expose-Headers = %q lists WWW-Authenticate for a backend challenge", got)
	}
}

// A backend that sends 103 Early Hints with CORS headers must not leak them,
// and the gateway's own CORS headers must still be on the final reply.
func TestBackendEarlyHintsCORSHeaders(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://evil.example")
		w.Header().Set("Link", "</x.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("WWW-Authenticate", upstreamChallenge)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(be.Close)
	h, _ := testHandler(t, upstreamCfg(be, nil))
	gw := httptest.NewServer(h)
	t.Cleanup(gw.Close)

	var interim http.Header
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, hd textproto.MIMEHeader) error {
		interim = http.Header(hd)
		return nil
	}}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace),
		http.MethodPost, gw.URL+"/mcp/real", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Content-Type", "application/json")
	req.Host = "localhost"
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := interim.Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("103 reply carried Allow-Origin %q", got)
	}
	if got := resp.Header["Access-Control-Allow-Origin"]; len(got) != 1 || got[0] != "https://app.example.com" {
		t.Errorf("final Allow-Origin = %q, want only the gateway's", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); got == "" {
		t.Error("gateway's Allow-Methods lost after the 103")
	}
	if got := resp.Header.Get("Access-Control-Expose-Headers"); strings.Contains(got, "WWW-Authenticate") {
		t.Errorf("Expose-Headers = %q lists a backend challenge", got)
	}
}

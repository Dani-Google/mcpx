package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
)

// TestInjectedHeadersReplaceClientHeaders checks configured backend headers
// reach the upstream and win over a client-supplied header of the same name.
func TestInjectedHeadersReplaceClientHeaders(t *testing.T) {
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(up.Close)

	cfg := &config.Config{Servers: []config.ServerConfig{{
		Name: "up", URL: up.URL, Transport: "http",
		Headers: map[string]string{"Authorization": "Bearer backend-key", "x-tenant": "acme"},
	}}}
	gw := newGatewayFromConfig(t, cfg)

	req := httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer client-forged")
	req.Header.Set("X-Other", "kept")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if v := got.Values("Authorization"); len(v) != 1 || v[0] != "Bearer backend-key" {
		t.Errorf("upstream Authorization = %q, want only the injected value", v)
	}
	if v := got.Get("X-Tenant"); v != "acme" {
		t.Errorf("upstream X-Tenant = %q", v)
	}
	if v := got.Get("X-Other"); v != "kept" {
		t.Errorf("unrelated client header dropped: X-Other = %q", v)
	}
}

// TestConnectionHeaderCannotStripInjectedHeaders: ReverseProxy removes the
// headers a request's Connection header names (hop-by-hop, RFC 9110 §7.6.1)
// after the director runs. A client must not be able to use that to delete
// headers the gateway sets: backend credentials, or the Accept pin on
// tools/list that keeps the response inspectable.
func TestConnectionHeaderCannotStripInjectedHeaders(t *testing.T) {
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	t.Cleanup(up.Close)

	cfg := &config.Config{Servers: []config.ServerConfig{{
		Name: "up", URL: up.URL, Transport: "http",
		Headers: map[string]string{"Authorization": "Bearer backend-key", "X-Tenant": "acme"},
	}}}
	gw := newGatewayFromConfig(t, cfg, integrity.ModeWarn)

	for _, conn := range []string{
		"Authorization, X-Tenant, Accept",
		"keep-alive, authorization",
		"ACCEPT",
		"upgrade, Authorization",
	} {
		got = nil
		req := httptest.NewRequest(http.MethodPost, "/mcp/up", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Connection", conn)
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("X-Other", "kept")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("Connection: %s: status = %d, body = %s", conn, rec.Code, rec.Body)
		}
		if v := got.Get("Authorization"); v != "Bearer backend-key" {
			t.Errorf("Connection: %s: upstream Authorization = %q, want the injected value", conn, v)
		}
		if v := got.Get("X-Tenant"); v != "acme" {
			t.Errorf("Connection: %s: upstream X-Tenant = %q, want the injected value", conn, v)
		}
		if v := got.Get("Accept"); v != "application/json" {
			t.Errorf("Connection: %s: upstream Accept = %q, want application/json (tools/list pin)", conn, v)
		}
		if v := got.Get("X-Other"); v != "kept" {
			t.Errorf("Connection: %s: unrelated client header dropped: X-Other = %q", conn, v)
		}
		if v := got.Get("Upgrade"); v != "" {
			t.Errorf("Connection: %s: upstream got Upgrade = %q, want upgrades refused", conn, v)
		}
	}
}

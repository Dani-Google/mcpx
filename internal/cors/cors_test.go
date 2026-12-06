package cors

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPreflightRequest(t *testing.T) {
	handler := Middleware(DefaultConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("preflight should not reach the next handler")
	}))

	req := httptest.NewRequest("OPTIONS", "/mcp/test", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204, got %d", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("expected *, got %s", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Headers"); got == "" {
		t.Error("expected allow-headers to be set")
	}
}

func TestAllowAllOrigins(t *testing.T) {
	handler := Middleware(DefaultConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/mcp/test", nil)
	req.Header.Set("Origin", "http://any-origin.example.com")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("expected *, got %s", got)
	}
}

func TestSpecificOrigins(t *testing.T) {
	cfg := Config{
		AllowedOrigins: []string{"http://localhost:3000", "https://app.example.com"},
		AllowedMethods: []string{"GET", "POST"},
		AllowedHeaders: []string{"Content-Type", "Authorization"},
	}

	handler := Middleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed origin
	req := httptest.NewRequest("POST", "/mcp/test", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Errorf("expected http://localhost:3000, got %s", got)
	}

	// Disallowed origin
	req2 := httptest.NewRequest("POST", "/mcp/test", nil)
	req2.Header.Set("Origin", "http://evil.com")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	if got := w2.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("expected empty ACAO for disallowed origin, got %s", got)
	}
	if w2.Code != http.StatusForbidden {
		t.Errorf("expected 403 for disallowed origin, got %d", w2.Code)
	}
}

func TestPassesThroughNonPreflight(t *testing.T) {
	reached := false
	handler := Middleware(DefaultConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("POST", "/mcp/test", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if !reached {
		t.Error("expected POST to reach next handler")
	}
	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func originCfg(origins ...string) Config {
	return Config{
		AllowedOrigins: origins,
		AllowedMethods: []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders: []string{"Content-Type"},
	}
}

func serve(cfg Config, method, origin string) (*httptest.ResponseRecorder, bool) {
	reached := false
	h := Middleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(method, "/mcp/test", nil)
	if origin != "\x00" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w, reached
}

const noOrigin = "\x00"

func TestDisallowedOriginGets403ForEveryMethod(t *testing.T) {
	for _, method := range []string{"POST", "GET", "OPTIONS", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			w, reached := serve(originCfg("https://app.example.com"), method, "https://evil.example")
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", w.Code)
			}
			if reached {
				t.Fatal("request reached the next handler")
			}
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("ACAO = %q, want empty", got)
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
			var body struct {
				Error struct{ Code, Message string } `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("body is not JSON: %v", err)
			}
			if body.Error.Code != "origin_not_allowed" {
				t.Errorf("code = %q, want origin_not_allowed", body.Error.Code)
			}
		})
	}
}

func TestAllowedAndAbsentOriginsPass(t *testing.T) {
	cfg := originCfg("https://app.example.com")
	w, reached := serve(cfg, "POST", "https://app.example.com")
	if w.Code != http.StatusOK || !reached {
		t.Fatalf("allowed origin: status %d reached %v", w.Code, reached)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("ACAO = %q", got)
	}
	w, reached = serve(cfg, "POST", noOrigin)
	if w.Code != http.StatusOK || !reached {
		t.Fatalf("no Origin: status %d reached %v", w.Code, reached)
	}
	w, _ = serve(cfg, "OPTIONS", noOrigin)
	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight without Origin: status %d, want 204", w.Code)
	}
	w, _ = serve(cfg, "OPTIONS", "https://app.example.com")
	if w.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight: status %d, want 204", w.Code)
	}
}

func TestWildcardNeverRejects(t *testing.T) {
	for _, o := range []string{"https://evil.example", "null", "http://localhost:1"} {
		w, reached := serve(originCfg("*"), "POST", o)
		if w.Code != http.StatusOK || !reached {
			t.Errorf("origin %q: status %d reached %v", o, w.Code, reached)
		}
	}
	w, reached := serve(originCfg("https://a.example", "*"), "POST", "https://evil.example")
	if w.Code != http.StatusOK || !reached {
		t.Errorf("wildcard in list: status %d reached %v", w.Code, reached)
	}
}

func TestOriginNormalisation(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		origin     string
		want       int
	}{
		{"case differs", "https://App.Example.com", "https://app.example.com", 200},
		{"configured trailing slash", "https://app.example.com/", "https://app.example.com", 200},
		{"default https port", "https://app.example.com:443", "https://app.example.com", 200},
		{"request default https port", "https://app.example.com", "https://app.example.com:443", 200},
		{"default http port", "http://localhost:80", "http://localhost", 200},
		{"explicit port must match", "http://localhost:3000", "http://localhost:3001", 403},
		{"missing port is not 3000", "http://localhost:3000", "http://localhost", 403},
		{"scheme must match", "https://app.example.com", "http://app.example.com", 403},
		{"subdomain is different", "https://example.com", "https://app.example.com", 403},
		{"suffix trick", "https://example.com", "https://example.com.evil.example", 403},
		{"userinfo trick", "https://example.com", "https://example.com@evil.example", 403},
		{"path is not an origin", "https://example.com", "https://example.com/x", 403},
		{"null not allowed by default", "https://example.com", "null", 403},
		{"request trailing slashes", "https://example.com", "https://example.com//", 403},
		{"empty Origin value", "https://example.com", "", 403},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, _ := serve(originCfg(tt.configured), "POST", tt.origin)
			if w.Code != tt.want {
				t.Fatalf("configured %q origin %q: status %d, want %d", tt.configured, tt.origin, w.Code, tt.want)
			}
		})
	}
}

func TestNullOriginAllowedOnlyWhenListed(t *testing.T) {
	w, _ := serve(originCfg("null"), "POST", "null")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestEmptyListRejectsAnyOrigin(t *testing.T) {
	w, _ := serve(originCfg(), "POST", "https://app.example.com")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	w, _ = serve(originCfg(), "POST", noOrigin)
	if w.Code != http.StatusOK {
		t.Fatalf("no Origin: status = %d, want 200", w.Code)
	}
}

func TestDuplicateOriginHeadersRejected(t *testing.T) {
	h := Middleware(originCfg("https://app.example.com"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached the next handler")
	}))
	req := httptest.NewRequest("POST", "/mcp/test", nil)
	req.Header.Add("Origin", "https://app.example.com")
	req.Header.Add("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func TestOnRejectCalled(t *testing.T) {
	var got string
	cfg := originCfg("https://app.example.com")
	cfg.OnReject = func(r *http.Request, origin string) { got = origin }
	serve(cfg, "POST", "https://evil.example")
	if got != "https://evil.example" {
		t.Fatalf("OnReject origin = %q", got)
	}
	got = ""
	serve(cfg, "POST", "https://app.example.com")
	if got != "" {
		t.Fatalf("OnReject called for an allowed origin: %q", got)
	}
}

func TestVaryOriginOnAllowedAndRejected(t *testing.T) {
	cfg := originCfg("https://app.example.com")
	for _, o := range []string{"https://app.example.com", "https://evil.example"} {
		w, _ := serve(cfg, "POST", o)
		if w.Header().Get("Vary") != "Origin" {
			t.Errorf("origin %q: Vary = %q", o, w.Header().Get("Vary"))
		}
	}
}

func TestVaryOriginWithoutOrigin(t *testing.T) {
	w, _ := serve(originCfg("https://app.example.com"), "GET", noOrigin)
	if w.Header().Get("Vary") != "Origin" {
		t.Errorf("Vary = %q, want Origin", w.Header().Get("Vary"))
	}
}

func TestPaddedWildcardIsWildcard(t *testing.T) {
	w, _ := serve(originCfg(" * "), "POST", "https://anything.example")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestOriginGuard(t *testing.T) {
	h := OriginGuard(originCfg("https://app.example.com"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tests := []struct {
		name   string
		origin []string
		want   int
	}{
		{"none", nil, 200},
		{"listed", []string{"https://app.example.com"}, 200},
		{"other", []string{"https://evil.example"}, 403},
		{"null", []string{"null"}, 403},
		{"empty", []string{""}, 403},
		{"repeated", []string{"https://app.example.com", "https://app.example.com"}, 403},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/health", nil)
			if tt.origin != nil {
				r.Header["Origin"] = tt.origin
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d", w.Code, tt.want)
			}
			if tt.want == 403 && !strings.Contains(w.Body.String(), "origin_not_allowed") {
				t.Fatalf("body = %s", w.Body.String())
			}
			if w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("guard must not add CORS headers")
			}
		})
	}
}

func TestOriginGuardWildcardIsPassThrough(t *testing.T) {
	h := OriginGuard(originCfg("*"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
}

package auth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/auth"
	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
}

func TestMiddleware_Disabled(t *testing.T) {
	cfg := config.AuthConfig{Enabled: false}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMiddleware_Bearer_Valid(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "bearer", Token: "secret-token"}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMiddleware_Bearer_MissingHeader(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "bearer", Token: "secret-token"}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMiddleware_Bearer_InvalidToken(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "bearer", Token: "secret-token"}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMiddleware_APIKey_Valid(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "api_key", Token: "my-api-key", Header: "X-API-Key"}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-API-Key", "my-api-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestMiddleware_APIKey_DefaultHeader(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "api_key", Token: "my-api-key"}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-API-Key", "my-api-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default header, got %d", rec.Code)
	}
}

func TestMiddleware_APIKey_InvalidKey(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "api_key", Token: "my-api-key"}
	h := auth.Middleware(cfg)(okHandler())

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-API-Key", "wrong-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestMiddleware_Bearer_ConstantTimeComparison(t *testing.T) {
	cfg := config.AuthConfig{Enabled: true, Type: "bearer", Token: "correct-token-value"}
	h := auth.Middleware(cfg)(okHandler())

	// Both wrong tokens should result in 401 regardless of similarity
	tokens := []string{"x", "correct-token-valu", "correct-token-value!", "completely-different"}
	for _, tok := range tokens {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for token %q, got %d", tok, rec.Code)
		}
	}
}

// TestMiddleware_StripsGatewayCredential checks the credential presented to
// the gateway is removed before the request continues toward a backend.
func TestMiddleware_StripsGatewayCredential(t *testing.T) {
	cases := []struct {
		name, header, value string
		cfg                 config.AuthConfig
	}{
		{"bearer", "Authorization", "Bearer tok", config.AuthConfig{Enabled: true, Type: "bearer", Token: "tok"}},
		{"api_key default", "X-API-Key", "tok", config.AuthConfig{Enabled: true, Type: "api_key", Token: "tok"}},
		{"api_key custom", "X-Gateway-Key", "tok", config.AuthConfig{Enabled: true, Type: "api_key", Token: "tok", Header: "X-Gateway-Key"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var leaked string
			h := auth.Middleware(c.cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				leaked = r.Header.Get(c.header)
			}))
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.Header.Set(c.header, c.value)
			h.ServeHTTP(httptest.NewRecorder(), req)
			if leaked != "" {
				t.Errorf("%s still present downstream: %q", c.header, leaked)
			}
		})
	}
}

// TestMiddleware_DisabledKeepsAuthorization checks that with gateway auth
// off, an Authorization header is not the gateway's and passes through.
func TestMiddleware_DisabledKeepsAuthorization(t *testing.T) {
	var seen string
	h := auth.Middleware(config.AuthConfig{Enabled: false})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Authorization")
	}))
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer backend-token")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if seen != "Bearer backend-token" {
		t.Errorf("Authorization = %q, want passthrough when auth is disabled", seen)
	}
}

// An enabled middleware with a type it does not know must refuse the request
// instead of letting it through (#189). Config validation rejects these
// types, so this is the second line of defence.
func TestMiddleware_UnknownTypeFailsClosed(t *testing.T) {
	for _, typ := range []string{"", "bearer-token", "Bearer", "NONE", " none", "basic"} {
		t.Run("type="+typ, func(t *testing.T) {
			called := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
			cfg := config.AuthConfig{Enabled: true, Type: typ, Token: "secret"}
			h := auth.Middleware(cfg)(next)

			for _, hdr := range []map[string]string{
				nil,
				{"Authorization": "Bearer secret"},
				{"X-API-Key": "secret"},
			} {
				req := httptest.NewRequest(http.MethodPost, "/", nil)
				for k, v := range hdr {
					req.Header.Set(k, v)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("headers %v: status = %d, want 401", hdr, rec.Code)
				}
			}
			if called {
				t.Fatal("next handler was called for an unknown auth type")
			}
		})
	}
}

// type "none" is the explicit opt-out: requests pass, and headers are left
// alone.
func TestMiddleware_NonePassesThrough(t *testing.T) {
	var got string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	})
	h := auth.Middleware(config.AuthConfig{Enabled: true, Type: "none"})(next)

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer for-the-backend")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got != "Bearer for-the-backend" {
		t.Fatalf("Authorization = %q, want it untouched", got)
	}
}

// type "oauth" with no oauth section has no validator to check a token
// with. Config validation rejects it; if that is bypassed the middleware
// must answer 401, not panic or pass the request on.
func TestMiddleware_OAuthWithoutConfigFailsClosed(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	h := auth.Middleware(config.AuthConfig{Enabled: true, Type: "oauth"})(next)

	for _, hdr := range []string{"", "Bearer some.jwt.value", "Basic abc"} {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Authorization %q: status = %d, want 401", hdr, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "authentication is misconfigured") {
			t.Fatalf("Authorization %q: body = %q, want the misconfigured message", hdr, rec.Body.String())
		}
	}
	if called {
		t.Fatal("next handler was called without an oauth validator")
	}
}

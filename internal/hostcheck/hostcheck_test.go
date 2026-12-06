package hostcheck

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, m *Matcher, host string) *httptest.ResponseRecorder {
	t.Helper()
	called := false
	h := Middleware(m, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if (w.Code == http.StatusOK) != called {
		t.Fatalf("status %d but next called = %v", w.Code, called)
	}
	return w
}

func TestMatch(t *testing.T) {
	tests := []struct {
		name    string
		allowed []string
		host    string
		want    bool
	}{
		{"exact", []string{"gw.example.com"}, "gw.example.com", true},
		{"case", []string{"GW.Example.com"}, "gw.EXAMPLE.com", true},
		{"any port when entry has none", []string{"localhost"}, "localhost:8080", true},
		{"trailing dot", []string{"gw.example.com"}, "gw.example.com.", true},
		{"entry port must match", []string{"localhost:8080"}, "localhost:9090", false},
		{"entry port matches", []string{"localhost:8080"}, "localhost:8080", true},
		{"entry port, default port omitted (80)", []string{"gw.example.com:80"}, "gw.example.com", true},
		{"entry port 443, omitted", []string{"gw.example.com:443"}, "gw.example.com", true},
		{"entry port 8080, omitted", []string{"gw.example.com:8080"}, "gw.example.com", false},
		{"ipv6 bracketed host", []string{"[::1]"}, "[::1]:8080", true},
		{"ipv6 no port", []string{"[::1]"}, "[::1]", true},
		{"ipv6 bare entry", []string{"::1"}, "[::1]:8080", true},
		{"ipv6 long form", []string{"::1"}, "[0:0:0:0:0:0:0:1]", true},
		{"ipv6 entry with port", []string{"[::1]:8080"}, "[::1]:8080", true},
		{"ipv6 entry with port mismatch", []string{"[::1]:8080"}, "[::1]:81", false},
		{"ipv4", []string{"127.0.0.1"}, "127.0.0.1:8080", true},
		{"other host", []string{"localhost"}, "attacker.example", false},
		{"suffix trick", []string{"localhost"}, "localhost.attacker.example", false},
		{"prefix trick", []string{"localhost"}, "attacker.example.localhost", false},
		{"userinfo trick", []string{"localhost"}, "localhost@attacker.example", false},
		{"userinfo trick 2", []string{"localhost"}, "attacker.example@localhost", false},
		{"empty host", []string{"localhost"}, "", false},
		{"kelvin sign is not k", []string{"kubernetes.local"}, "\u212aubernetes.local", false},
		{"non-ascii Host refused", []string{"localhost"}, "l\u00f6calhost", false},
		{"bad port", []string{"localhost"}, "localhost:abc", false},
		{"empty port", []string{"localhost"}, "localhost:", false},
		{"huge port", []string{"localhost"}, "localhost:99999", false},
		{"unclosed bracket", []string{"::1"}, "[::1", false},
		{"space", []string{"localhost"}, "local host", false},
		{"slash", []string{"localhost"}, "localhost/x", false},
		{"wildcard", []string{"*"}, "anything.example", true},
		{"wildcard padded", []string{" * "}, "anything.example", true},
		{"wildcard allows empty", []string{"*"}, "", true},
		{"empty list allows everything", nil, "anything.example", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := New(tt.allowed)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Allows(tt.host); got != tt.want {
				t.Fatalf("Allows(%q) with %v = %v, want %v", tt.host, tt.allowed, got, tt.want)
			}
		})
	}
}

func TestNewRejectsBadEntries(t *testing.T) {
	for _, e := range []string{"", "  ", "http://example.com", "example.com/path", "ex ample.com", "a@b", "host:abc", "host:0", "host:70000", "[::1", "[::1]x", "fe80::1%eth0", "*.example.com", "\u212aubernetes.local", "b\u00fccher.example"} {
		if _, err := New([]string{e}); err == nil {
			t.Errorf("entry %q accepted", e)
		}
	}
}

func TestMiddleware(t *testing.T) {
	m, _ := New([]string{"localhost"})
	if w := serve(t, m, "localhost:8080"); w.Code != http.StatusOK {
		t.Fatalf("allowed host got %d", w.Code)
	}
	w := serve(t, m, "attacker.example")
	if w.Code != http.StatusForbidden {
		t.Fatalf("code = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"code":"host_not_allowed"`) {
		t.Fatalf("body = %s", w.Body.String())
	}
}

func TestMiddlewareNilOrInactiveMatcherPassesThrough(t *testing.T) {
	var nilM *Matcher
	if w := serve(t, nilM, "attacker.example"); w.Code != http.StatusOK {
		t.Fatalf("nil matcher refused: %d", w.Code)
	}
	m, _ := New([]string{"*"})
	if w := serve(t, m, "attacker.example"); w.Code != http.StatusOK {
		t.Fatalf("wildcard refused: %d", w.Code)
	}
}

func TestOnRejectGetsRawHost(t *testing.T) {
	m, _ := New([]string{"localhost"})
	var got string
	h := Middleware(m, func(_ *http.Request, host string) { got = host }, http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodGet, "/mcp/x", nil)
	r.Host = "evil.example:1"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "evil.example:1" {
		t.Fatalf("got %q", got)
	}
}

func TestForwardedHostIgnored(t *testing.T) {
	m, _ := New([]string{"localhost"})
	h := Middleware(m, nil, http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r.Host = "attacker.example"
	r.Header.Set("X-Forwarded-Host", "localhost")
	r.Header.Set("Forwarded", "host=localhost")
	r.Header.Set("X-Original-Host", "localhost")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("forwarded header trusted: %d", w.Code)
	}
}

func TestDefaultsFor(t *testing.T) {
	tests := []struct {
		listen string
		want   []string
	}{
		{"127.0.0.1:8080", []string{"localhost", "127.0.0.1", "[::1]"}},
		{"localhost:8080", []string{"localhost", "127.0.0.1", "[::1]"}},
		{"[::1]:8080", []string{"localhost", "127.0.0.1", "[::1]"}},
		{"127.0.0.2:8080", []string{"localhost", "127.0.0.1", "[::1]", "127.0.0.2"}},
		{":8080", nil},
		{"0.0.0.0:8080", nil},
		{"10.0.0.5:8080", nil},
		{"nonsense", nil},
	}
	for _, tt := range tests {
		got := DefaultsFor(tt.listen)
		if strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Errorf("DefaultsFor(%q) = %v, want %v", tt.listen, got, tt.want)
		}
	}
}

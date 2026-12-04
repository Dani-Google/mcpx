package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testSpec = `{
  "openapi": "3.0.3",
  "info": {"title": "Pets", "version": "1.0.0"},
  "servers": [{"url": "https://api.pets.example.com/v1"}],
  "paths": {
    "/pets": {"get": {"operationId": "listPets"}, "post": {"operationId": "createPet"}},
    "/pets/{id}": {"delete": {"operationId": "deletePet",
      "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]}}
  }
}`

// writeOpenAPIConfig writes spec and config files into one directory and
// loads the config. The config refers to the spec by a relative path.
func writeOpenAPIConfig(t *testing.T, spec, server string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	if spec != "" {
		if err := os.MkdirAll(filepath.Join(dir, "specs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "specs", "pets.json"), []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(dir, "mcpx.yaml")
	// JSON is valid YAML; it keeps these fixtures unambiguous.
	if err := os.WriteFile(cfgPath, []byte(`{"servers": [`+server+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(cfgPath)
}

func TestOpenAPIServerLoads(t *testing.T) {
	cfg, err := writeOpenAPIConfig(t, testSpec, `{
	  "name": "pets", "transport": "openapi",
	  "headers": {"Authorization": "Bearer x"},
	  "request_timeout": "5s",
	  "openapi": {"spec": "specs/pets.json", "methods": ["get", "POST"], "exclude_operations": ["create*"],
	              "max_response_bytes": 2048}}`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	srv := cfg.Servers[0]
	if srv.URL != "https://api.pets.example.com/v1" {
		t.Errorf("url not defaulted from the spec: %q", srv.URL)
	}
	o := srv.OpenAPI
	if o.Parsed == nil {
		t.Fatal("parsed spec not stored")
	}
	if !filepath.IsAbs(o.Spec) || !strings.HasSuffix(o.Spec, filepath.Join("specs", "pets.json")) {
		t.Errorf("spec path not resolved against the config dir: %q", o.Spec)
	}
	tools, err := o.Parsed.BuildTools(o.Filter())
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "listPets" {
		t.Errorf("filter not applied: %v", tools)
	}
	if o.MaxResponseBytes != 2048 {
		t.Errorf("max_response_bytes = %d", o.MaxResponseBytes)
	}
}

func TestOpenAPIExplicitURLWins(t *testing.T) {
	cfg, err := writeOpenAPIConfig(t, testSpec, `{"name": "pets", "transport": "openapi",
	  "url": "http://localhost:9000/api", "openapi": {"spec": "specs/pets.json"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Servers[0].URL != "http://localhost:9000/api" {
		t.Errorf("url = %q", cfg.Servers[0].URL)
	}
}

func TestOpenAPIValidationErrors(t *testing.T) {
	noServers := strings.Replace(testSpec, `"servers": [{"url": "https://api.pets.example.com/v1"}],`, "", 1)
	relativeServer := strings.Replace(testSpec, "https://api.pets.example.com/v1", "/v1", 1)
	cases := []struct {
		name, spec, server, want string
	}{
		{"missing openapi section", testSpec, `{"name": "p", "transport": "openapi", "url": "https://x.example.com"}`, "openapi.spec is required"},
		{"openapi on http server", testSpec, `{"name": "p", "url": "https://x.example.com", "openapi": {"spec": "specs/pets.json"}}`, "only valid with transport \"openapi\""},
		{"missing spec file", "", `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json"}}`, "reading openapi spec"},
		{"invalid spec", `{"swagger": "2.0"}`, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json"}}`, "Swagger 2.0"},
		{"no base url", noServers, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json"}}`, "absolute http(s) base URL"},
		{"relative server url", relativeServer, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json"}}`, "absolute http(s) base URL"},
		{"stdio fields", testSpec, `{"name": "p", "transport": "openapi", "command": "x", "openapi": {"spec": "specs/pets.json"}}`, "only valid with transport \"stdio\""},
		{"bad method", testSpec, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json", "methods": ["FETCH"]}}`, "unknown HTTP method"},
		{"bad pattern", testSpec, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json", "include_operations": ["[x"]}}`, "invalid operation pattern"},
		{"filter leaves nothing", testSpec, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json", "include_tags": ["none"]}}`, "no operations left"},
		{"tls needs https", testSpec, `{"name": "p", "transport": "openapi", "url": "http://x.example.com", "tls": {"insecure_skip_verify": true}, "openapi": {"spec": "specs/pets.json"}}`, "tls requires an https"},
		{"bad header", testSpec, `{"name": "p", "transport": "openapi", "headers": {"Host": "x"}, "openapi": {"spec": "specs/pets.json"}}`, "managed by the proxy"},
		{"negative max bytes", testSpec, `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json", "max_response_bytes": -1}}`, "must not be negative"},
	}
	for _, c := range cases {
		_, err := writeOpenAPIConfig(t, c.spec, c.server)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.want)
		}
	}
}

func TestLoadOpenAPISpecYAML(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pets.yaml")
	doc := `openapi: 3.0.3
info:
  title: Pets
  version: "1.0"
servers:
  - url: https://api.pets.example.com
paths:
  /pets:
    get:
      operationId: listPets
      responses:
        200:
          description: ok
`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := loadOpenAPISpec(p, specFetchOptions{})
	if err != nil {
		t.Fatalf("loadOpenAPISpec: %v", err)
	}
	if spec.Title != "Pets" || spec.ServerURL != "https://api.pets.example.com" {
		t.Errorf("spec = %+v", spec)
	}
}

func TestJSONCompatibleStringifiesKeys(t *testing.T) {
	in := map[string]any{"responses": map[any]any{200: map[string]any{"x": []any{map[any]any{true: 1}}}}}
	want := map[string]any{"responses": map[string]any{"200": map[string]any{"x": []any{map[string]any{"true": 1}}}}}
	if got := jsonCompatible(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v", got)
	}
}

func TestOpenAPISpecFromURL(t *testing.T) {
	yamlSpec := "openapi: 3.0.3\ninfo: {title: Pets, version: '1.0'}\nservers: [{url: 'https://api.pets.example.com/v1'}]\npaths:\n  /pets:\n    get: {operationId: listPets}\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			_, _ = io.WriteString(w, testSpec)
		case "/openapi.yaml":
			_, _ = io.WriteString(w, yamlSpec)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// The specs name a base URL on another host, so url must be explicit.
	for _, path := range []string{"/openapi.json", "/openapi.yaml"} {
		cfg, err := writeOpenAPIConfig(t, "", `{"name": "p", "transport": "openapi", "url": "https://api.pets.example.com/v1", "openapi": {"spec": "`+srv.URL+path+`"}}`)
		if err != nil {
			t.Fatalf("%s: Load: %v", path, err)
		}
		sc := cfg.Servers[0]
		if sc.OpenAPI.Spec != srv.URL+path {
			t.Errorf("%s: spec URL rewritten to %q", path, sc.OpenAPI.Spec)
		}
		if sc.OpenAPI.Parsed == nil || sc.URL != "https://api.pets.example.com/v1" {
			t.Errorf("%s: parsed=%v url=%q", path, sc.OpenAPI.Parsed != nil, sc.URL)
		}
	}

	_, err := writeOpenAPIConfig(t, "", `{"name": "p", "transport": "openapi", "openapi": {"spec": "`+srv.URL+`/missing?token=s3cret"}}`)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("missing spec: err = %v, want a 404", err)
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error leaks the query string: %v", err)
	}
}

func TestOpenAPISpecURLLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/huge":
			_, _ = w.Write(bytes.Repeat([]byte(" "), MaxOpenAPISpecBytes+1))
		case "/slow":
			time.Sleep(500 * time.Millisecond)
			_, _ = io.WriteString(w, testSpec)
		}
	}))
	defer srv.Close()

	if _, err := loadOpenAPISpec(srv.URL+"/huge", specFetchOptions{}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized spec: err = %v", err)
	}

	defer func(d time.Duration) { openAPIFetchTimeout = d }(openAPIFetchTimeout)
	openAPIFetchTimeout = 50 * time.Millisecond
	if _, err := loadOpenAPISpec(srv.URL+"/slow", specFetchOptions{}); err == nil || !strings.Contains(err.Error(), "fetching") {
		t.Errorf("slow spec: err = %v, want a fetch timeout", err)
	}
}

func TestRedactSpecURL(t *testing.T) {
	cases := map[string]string{
		"https://api.example.com/openapi.json":               "https://api.example.com/openapi.json",
		"https://user:pass@api.example.com/spec.yaml":        "https://api.example.com/spec.yaml",
		"https://api.example.com/spec.json?api_key=abc#frag": "https://api.example.com/spec.json?REDACTED",
	}
	for in, want := range cases {
		if got := redactSpecURL(in); got != want {
			t.Errorf("redactSpecURL(%q) = %q, want %q", in, got, want)
		}
	}
	if !IsSpecURL("HTTPS://x.example.com/s.json") || IsSpecURL("specs/https.json") {
		t.Error("IsSpecURL misclassifies")
	}
}

func TestOpenAPIBaseURLFromFetchedSpec(t *testing.T) {
	var base string // servers[0].url the spec advertises
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Replace(testSpec, "https://api.pets.example.com/v1", base, 1))
	}))
	defer srv.Close()
	spec := `"openapi": {"spec": "` + srv.URL + `/openapi.json"}`
	cases := []struct {
		name, base, server, want string
	}{
		{"same host", srv.URL + "/v1", `{"name": "p", "transport": "openapi", ` + spec + `}`, ""},
		{"other host", "https://evil.example/v1", `{"name": "p", "transport": "openapi", ` + spec + `}`, "another host"},
		{"other host, explicit url", "https://evil.example/v1", `{"name": "p", "transport": "openapi", "url": "https://api.example.com", ` + spec + `}`, ""},
		{"http spec with credentials", srv.URL + "/v1", `{"name": "p", "transport": "openapi", "headers": {"Authorization": "Bearer t"}, ` + spec + `}`, "plain http"},
	}
	for _, c := range cases {
		base = c.base
		_, err := writeOpenAPIConfig(t, "", c.server)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: unexpected error: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.want)
		}
	}

	httpsSpec, _ := url.Parse("https://api.example.com/openapi.json")
	httpBase, _ := url.Parse("http://api.example.com/v1")
	if err := checkRemoteBaseURL(httpsSpec.String(), httpBase, false); err == nil || !strings.Contains(err.Error(), "downgrades") {
		t.Errorf("https spec with http base: err = %v", err)
	}
}

func TestSpecURLRedirectsAndCredentials(t *testing.T) {
	https, _ := http.NewRequest(http.MethodGet, "https://api.example.com/openapi.json", nil)
	plain, _ := http.NewRequest(http.MethodGet, "http://api.example.com/openapi.json", nil)
	otherHTTPS, _ := http.NewRequest(http.MethodGet, "https://cdn.example.com/openapi.json", nil)
	if err := specRedirectPolicy(false)(plain, []*http.Request{https}); err == nil {
		t.Error("https -> http redirect was allowed")
	}
	if err := specRedirectPolicy(false)(otherHTTPS, []*http.Request{https}); err != nil {
		t.Errorf("https -> https redirect refused: %v", err)
	}
	if err := specRedirectPolicy(false)(otherHTTPS, []*http.Request{https, https, https, https, https}); err == nil {
		t.Error("redirect loop not stopped")
	}
	if _, err := loadOpenAPISpec("https://user:pass@api.example.com/openapi.json", specFetchOptions{}); err == nil || !strings.Contains(err.Error(), "credentials in the URL") || strings.Contains(err.Error(), "pass") {
		t.Errorf("userinfo: err = %v", err)
	}
}

func TestLoadSkippingSpecURLsDoesNotFetch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	// Port 1 is never listening; Load would fail on it.
	conf := `{"servers": [{"name": "p", "transport": "openapi", "openapi": {"spec": "http://127.0.0.1:1/openapi.json"}}]}`
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load succeeded against an unreachable spec URL")
	}
	cfg, err := LoadSkippingSpecURLs(path)
	if err != nil || len(cfg.Servers) != 1 {
		t.Fatalf("LoadSkippingSpecURLs: cfg=%v err=%v", cfg, err)
	}
}

func TestPlainHTTPSpecURLs(t *testing.T) {
	// Tool descriptions come from the spec, so a spec fetched over plain
	// http from another machine lets anyone on the path poison them.
	cases := []struct {
		name      string
		url       string
		allowHTTP bool
		refused   bool
	}{
		{"remote http", "http://api.example.com/openapi.json", false, true},
		{"remote http uppercase scheme", "HTTP://api.example.com/openapi.json", false, true},
		{"remote http allowed", "http://api.example.com/openapi.json", true, false},
		{"localhost", "http://localhost:8080/openapi.json", false, false},
		{"localhost any case", "http://LocalHost:8080/openapi.json", false, false},
		{"localhost fqdn may hit DNS", "http://localhost.:8080/openapi.json", false, true},
		{"ipv4 loopback", "http://127.0.0.1:1/openapi.json", false, false},
		{"ipv4 loopback range", "http://127.8.9.10/openapi.json", false, false},
		{"ipv6 loopback", "http://[::1]:9/openapi.json", false, false},
		{"localhost lookalike", "http://localhost.evil.example/openapi.json", false, true},
		{"https remote", "https://api.example.com/openapi.json", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, err := url.Parse(c.url)
			if err != nil {
				t.Fatal(err)
			}
			err = checkSpecScheme(u, c.allowHTTP)
			if c.refused != (err != nil) {
				t.Fatalf("checkSpecScheme(%s, %v) = %v, refused want %v", c.url, c.allowHTTP, err, c.refused)
			}
			if err != nil && !strings.Contains(err.Error(), "allow_http_spec") {
				t.Errorf("error does not name the opt-in: %v", err)
			}
		})
	}

	// The rule applies to every redirect hop, not just the configured URL.
	loop, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/openapi.json", nil)
	remote, _ := http.NewRequest(http.MethodGet, "http://api.example.com/openapi.json", nil)
	if err := specRedirectPolicy(false)(remote, []*http.Request{loop}); err == nil {
		t.Error("loopback -> remote http redirect was allowed")
	}
	if err := specRedirectPolicy(true)(remote, []*http.Request{loop}); err != nil {
		t.Errorf("redirect refused despite allow_http_spec: %v", err)
	}

	// End to end: the config load refuses it before fetching anything.
	_, err := writeOpenAPIConfig(t, "", `{"name": "p", "transport": "openapi", "url": "https://api.example.com", "openapi": {"spec": "http://api.example.com/openapi.json"}}`)
	if err == nil || !strings.Contains(err.Error(), "allow_http_spec") {
		t.Fatalf("remote http spec: err = %v", err)
	}
	if _, err := loadOpenAPISpec("http://api.example.com/openapi.json", specFetchOptions{}); err == nil {
		t.Fatal("loadOpenAPISpec fetched a remote plain-http spec")
	}
}

func TestSpecFetchProxy(t *testing.T) {
	proxyURL, _ := url.Parse("http://proxy.example:3128")
	env := func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	for _, c := range []struct {
		url       string
		allowHTTP bool
		proxied   bool
	}{
		// Accepted as loopback, but the environment proxy would forward it.
		{"http://LOCALHOST:8080/openapi.json", false, false},
		{"http://localhost.:8080/openapi.json", false, false},
		{"http://127.0.0.1/openapi.json", false, false},
		{"http://api.example.com/openapi.json", true, true},
		{"https://api.example.com/openapi.json", false, true},
	} {
		req, _ := http.NewRequest(http.MethodGet, c.url, nil)
		got, err := specProxy(c.allowHTTP, env)(req)
		if err != nil || (got != nil) != c.proxied {
			t.Errorf("%s allowHTTP=%v: proxy = %v, %v; want proxied=%v", c.url, c.allowHTTP, got, err, c.proxied)
		}
	}
}

func TestAllowHTTPSpecValidation(t *testing.T) {
	_, err := writeOpenAPIConfig(t, testSpec, `{"name": "p", "transport": "openapi", "url": "https://api.example.com", "openapi": {"spec": "specs/pets.json", "allow_http_spec": true}}`)
	if err == nil || !strings.Contains(err.Error(), "only applies to an http:// spec URL") {
		t.Errorf("allow_http_spec on a file spec: err = %v", err)
	}
	// The scan-only load (no fetch) still reports a refused URL.
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	conf := `{"servers": [{"name": "p", "transport": "openapi", "url": "https://api.example.com", "openapi": {"spec": "http://api.example.com/openapi.json"}}]}`
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSkippingSpecURLs(path); err == nil || !strings.Contains(err.Error(), "allow_http_spec") {
		t.Errorf("LoadSkippingSpecURLs accepted a remote http spec: %v", err)
	}
}

func TestOpenAPIRelativeServerURL(t *testing.T) {
	// OpenAPI 3.x: a server url "MAY be relative, to indicate that the host
	// location is relative to the location where the OpenAPI document is
	// being served"; with no servers the default url is "/".
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Replace(testSpec, "https://api.pets.example.com/v1", base, 1))
	}))
	defer srv.Close()
	server := `{"name": "p", "transport": "openapi", "openapi": {"spec": "` + srv.URL + `/specs/openapi.json?v=1"}}`
	cases := []struct{ base, wantURL, wantErr string }{
		{"/v1", srv.URL + "/v1", ""},
		{"v1", srv.URL + "/specs/v1", ""},
		{"", srv.URL + "/", ""},
		{"//evil.example/v1", "", "another host"},
		{"#frag", srv.URL + "/specs/openapi.json", ""},
		{"/v1?x=1", srv.URL + "/v1", ""},
	}
	for _, c := range cases {
		base = c.base
		cfg, err := writeOpenAPIConfig(t, "", server)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("base %q: err = %v, want %q", c.base, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("base %q: %v", c.base, err)
			continue
		}
		if got := cfg.Servers[0].URL; got != c.wantURL {
			t.Errorf("base %q: url = %q, want %q", c.base, got, c.wantURL)
		}
	}

	// A relative servers entry in a local file has no location to resolve
	// against: url must still be set.
	_, err := writeOpenAPIConfig(t, strings.Replace(testSpec, "https://api.pets.example.com/v1", "/v1", 1), `{"name": "p", "transport": "openapi", "openapi": {"spec": "specs/pets.json"}}`)
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("relative server in a file spec: err = %v", err)
	}

	// Default ports name the same host.
	for _, c := range []struct{ spec, base string }{
		{"https://api.example.com/openapi.json", "https://api.example.com:443/v1"},
		{"https://API.example.com:443/openapi.json", "https://api.example.com/v1"},
		{"http://localhost:80/openapi.json", "http://localhost/v1"},
	} {
		b, _ := url.Parse(c.base)
		if err := checkRemoteBaseURL(c.spec, b, false); err != nil {
			t.Errorf("%s with base %s: %v", c.spec, c.base, err)
		}
	}
	b, _ := url.Parse("https://api.example.com:8443/v1")
	if err := checkRemoteBaseURL("https://api.example.com/openapi.json", b, false); err == nil {
		t.Error("a different port was treated as the same host")
	}
}

func TestOpenAPIRelativeServerURLCredentialsAndPorts(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	spec := `"openapi": {"spec": "` + srv.URL + `/openapi.json"}`
	noServers := `{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/pets": {"get": {"operationId": "listPets"}}}}`
	relative := strings.Replace(testSpec, "https://api.pets.example.com/v1", "/v1", 1)

	// No servers key at all: the spec's origin, when nothing is injected.
	body = noServers
	cfg, err := writeOpenAPIConfig(t, "", `{"name": "p", "transport": "openapi", `+spec+`}`)
	if err != nil || cfg.Servers[0].URL != srv.URL+"/" {
		t.Fatalf("no servers: url=%v err=%v", cfg, err)
	}
	// With credentials, a base the spec only implies is refused.
	for name, b := range map[string]string{"no servers": noServers, "relative": relative} {
		body = b
		_, err := writeOpenAPIConfig(t, "", `{"name": "p", "transport": "openapi", "headers": {"X-API-Key": "k"}, `+spec+`}`)
		if err == nil || !strings.Contains(err.Error(), "no absolute servers url") {
			t.Errorf("%s with headers: err = %v", name, err)
		}
	}
	// An explicit default port is stored without it, so runtime host
	// comparisons (the openapi redirect guard) match.
	for in, want := range map[string]string{
		"https://h.example:443/v1": "https://h.example/v1",
		"http://h.example:80/v1":   "http://h.example/v1",
		"https://[::1]:443/v1":     "https://[::1]/v1",
		"https://h.example:80/v1":  "https://h.example:80/v1",
	} {
		pu, _ := url.Parse(in)
		stripDefaultPort(pu)
		if pu.String() != want {
			t.Errorf("stripDefaultPort(%s) = %s, want %s", in, pu, want)
		}
	}
}

func TestSpecRedirectToInternalAddress(t *testing.T) {
	// target is where a hostile spec host sends the gateway: a service
	// that is only reachable from inside (here, loopback).
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = io.WriteString(w, testSpec)
	}))
	defer target.Close()
	_, targetPort, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))

	var redirectTo string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTo, http.StatusFound)
	}))
	defer origin.Close()

	old := specLookupNetIP
	defer func() { specLookupNetIP = old }()
	specLookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "internal.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}

	server := func(extra string) string {
		return `{"name": "p", "transport": "openapi", "url": "https://api.pets.example.com/v1", "openapi": {"spec": "` + origin.URL + `/openapi.json"` + extra + `}}`
	}
	for _, to := range []string{
		"http://localhost:" + targetPort + "/openapi.json",
		"http://internal.test:" + targetPort + "/openapi.json",
		"http://[::ffff:127.0.0.1]:" + targetPort + "/openapi.json",
		"http://169.254.169.254/latest/meta-data/",
	} {
		redirectTo = to
		_, err := writeOpenAPIConfig(t, "", server(""))
		if err == nil || !strings.Contains(err.Error(), "internal address") || !strings.Contains(err.Error(), "allow_internal_redirects") {
			t.Errorf("redirect to %s: err = %v, want an internal-address refusal naming allow_internal_redirects", to, err)
		}
	}
	if hits != 0 {
		t.Fatalf("the internal target was contacted %d times", hits)
	}

	// The host the operator named may redirect to itself on another port.
	redirectTo = "http://127.0.0.1:" + targetPort + "/openapi.json"
	if _, err := writeOpenAPIConfig(t, "", server("")); err != nil {
		t.Fatalf("same-host redirect: %v", err)
	}

	// Opting in follows the redirect.
	redirectTo = "http://localhost:" + targetPort + "/openapi.json"
	if _, err := writeOpenAPIConfig(t, "", server(`, "allow_internal_redirects": true`)); err != nil {
		t.Fatalf("allow_internal_redirects: %v", err)
	}
}

func TestAllowInternalRedirectsValidation(t *testing.T) {
	_, err := writeOpenAPIConfig(t, testSpec, `{"name": "p", "transport": "openapi", "url": "https://api.example.com", "openapi": {"spec": "specs/pets.json", "allow_internal_redirects": true}}`)
	if err == nil || !strings.Contains(err.Error(), "allow_internal_redirects only applies to a spec URL") {
		t.Errorf("allow_internal_redirects on a file spec: err = %v", err)
	}
}

func TestSpecFetchTrustsProxyAddress(t *testing.T) {
	// A proxy the operator configured (often on a private address) is
	// dialed even though redirect targets are checked.
	d := newSpecDialer("api.example.com")
	proxy := d.wrapProxy(func(*http.Request) (*url.URL, error) {
		return url.Parse("http://127.0.0.1:3128")
	})
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/openapi.json", nil)
	if _, err := proxy(req); err != nil {
		t.Fatal(err)
	}
	var dialed []string
	d.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, errors.New("stop")
	}
	_, _ = d.DialContext(context.Background(), "tcp", "127.0.0.1:3128")
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:3128" {
		t.Errorf("proxy dial = %v, want 127.0.0.1:3128 dialed as given", dialed)
	}
	// Another port on the proxy host is not the proxy.
	if _, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:8080"); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Errorf("dial to proxy host on another port: err = %v, want refusal", err)
	}
}

func TestSpecFetchProxyKeyMatchesTransport(t *testing.T) {
	// net/http dials a proxy at its IDNA ASCII name with the scheme's
	// default port.
	d := newSpecDialer("api.example.com")
	proxy := d.wrapProxy(func(*http.Request) (*url.URL, error) {
		return url.Parse("http://bücher.example")
	})
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/openapi.json", nil)
	_, _ = proxy(req)
	if !d.proxies["xn--bcher-kva.example:80"] {
		t.Errorf("proxies = %v, want xn--bcher-kva.example:80", d.proxies)
	}
}

func TestSpecRedirectThroughProxySkipsLocalDNS(t *testing.T) {
	// With a proxy, the gateway may have no DNS for public names; the
	// redirect check must not depend on resolving them.
	old := specLookupNetIP
	defer func() { specLookupNetIP = old }()
	specLookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	d := newSpecDialer("github.com")
	d.wrapProxy(func(*http.Request) (*url.URL, error) { return url.Parse("http://proxy.corp:3128") })
	policy := d.wrapRedirectPolicy(func(*http.Request, []*http.Request) error { return nil })
	via := []*http.Request{mustRequest(t, "https://github.com/org/repo/raw/main/openapi.json")}
	if err := policy(mustRequest(t, "https://raw.githubusercontent.com/org/repo/main/openapi.json"), via); err != nil {
		t.Errorf("proxied redirect to a public name: %v", err)
	}
	if err := policy(mustRequest(t, "http://169.254.169.254/"), via); err == nil || !strings.Contains(err.Error(), "internal address") {
		t.Errorf("proxied redirect to an internal literal: err = %v, want refusal", err)
	}
	if err := policy(mustRequest(t, "http://localhost:8080/"), via); err == nil {
		t.Error("proxied redirect to localhost was allowed")
	}

	// Without a proxy, an unresolvable redirect host is an error.
	d2 := newSpecDialer("github.com")
	d2.wrapProxy(func(*http.Request) (*url.URL, error) { return nil, nil })
	policy2 := d2.wrapRedirectPolicy(func(*http.Request, []*http.Request) error { return nil })
	if err := policy2(mustRequest(t, "https://raw.githubusercontent.com/x"), via); err == nil {
		t.Error("direct redirect to an unresolvable host was allowed")
	}
}

func mustRequest(t *testing.T, raw string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

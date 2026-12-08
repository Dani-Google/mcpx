// Package config handles loading and validating mcpx gateway configuration.
//
// Configuration is loaded from a YAML file specified with the -c flag.
// All sections are optional with sensible defaults.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/clientip"
	"github.com/rohitgollarahalli/mcpx/internal/egress"
	"github.com/rohitgollarahalli/mcpx/internal/hostcheck"
	"github.com/rohitgollarahalli/mcpx/internal/openapi"
	"golang.org/x/net/idna"
	"gopkg.in/yaml.v3"
)

// Duration accepts Go duration strings ("30s", "2m") in YAML.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	dd, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q (use Go syntax, e.g. \"30s\"): %w", s, err)
	}
	*d = Duration(dd)
	return nil
}

// Config is the top-level gateway configuration.
type Config struct {
	Listen string `yaml:"listen"`
	// AllowedHosts lists the Host header values the gateway answers, as a
	// guard against DNS rebinding. Empty: on a loopback listen address the
	// gateway allows localhost, 127.0.0.1 and [::1]; elsewhere any Host. "*"
	// allows any Host. See internal/hostcheck for the entry forms.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// TrustedProxies lists CIDR ranges or single IPs of reverse proxies whose
	// X-Forwarded-For header may be believed when working out the audit
	// client_ip. Empty (default): the header is never read.
	TrustedProxies []string                `yaml:"trusted_proxies"`
	Servers        []ServerConfig          `yaml:"servers"`
	Auth           *AuthConfig             `yaml:"auth"`
	Audit          *AuditConfig            `yaml:"audit"`
	RateLimit      *RateLimitConfig        `yaml:"rate_limit"`
	CORS           *CORSConfig             `yaml:"cors"`
	Inspection     *InspectionConfig       `yaml:"inspection"`
	Clients        map[string]ClientConfig `yaml:"clients"` // per-client policy overrides, keyed by client name
	// CircuitBreaker fails fast per backend after repeated upstream failures.
	// Settings are read once at startup (like inspection.tool_integrity) so
	// breaker state survives config hot-reloads; changing them needs a restart.
	CircuitBreaker *CircuitBreakerConfig `yaml:"circuit_breaker"`
	// Tracing configures OpenTelemetry distributed tracing. Like the circuit
	// breaker, its settings are read once at startup (the exporter connection
	// persists across reloads), so changing them needs a restart.
	Tracing *TracingConfig `yaml:"tracing"`
	// Cache configures response caching for idempotent tools. Store sizing is
	// read once at startup (cached entries survive reloads); which tools are
	// cacheable is per-server and does reload. Enabling it globally caches
	// nothing on its own: every cached tool is opted in under servers[].cache.
	Cache *CacheConfig `yaml:"cache"`
	// Limits caps client requests and backend replies so a broken or malicious
	// client or backend cannot exhaust memory. Unset fields take safe
	// defaults; see EffectiveLimits.
	Limits *LimitsConfig `yaml:"limits"`
	// Ops configures the operational endpoints /health, /servers and
	// /metrics. Unset: they are open, as before.
	Ops *OpsConfig `yaml:"ops"`

	// loadStarted is when Load began reading the file; see LoadStarted.
	loadStarted time.Time
	// skipSpecFetch makes validation skip fetching openapi spec URLs.
	skipSpecFetch bool
}

// Defaults and ceiling for the limits: block.
const (
	DefaultMaxToolsListBytes = 16 << 20
	DefaultMaxToolsPerServer = 10000
	DefaultMaxResponseBytes  = 64 << 20
	DefaultMaxSSEEventBytes  = 16 << 20
	DefaultMaxRequestBytes   = 4 << 20
	// MaxLimitValue is the largest value a limit may take (1 GiB, or
	// 1 billion tools), so a typo cannot turn a limit into no limit.
	MaxLimitValue = 1 << 30
)

// LimitsConfig caps what the gateway buffers or forwards, from a backend or a
// client. Zero or unset means the default; negative values and values above
// MaxLimitValue are config errors. There is no way to switch a limit off.
type LimitsConfig struct {
	// MaxToolsListBytes caps the size of one tools/list reply (default 16 MiB).
	MaxToolsListBytes int64 `yaml:"max_tools_list_bytes"`
	// MaxToolsPerServer caps the number of tools one tools/list reply may
	// carry (default 10000). Enforced when the reply is inspected
	// (inspection.tool_integrity or inspection.filter_tools_list), and by
	// mcpx scan.
	MaxToolsPerServer int64 `yaml:"max_tools_per_server"`
	// MaxResponseBytes caps any other non-streaming reply body (default 64 MiB).
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// MaxSSEEventBytes caps one server-sent event on a streaming reply
	// (default 16 MiB). The stream as a whole is not capped.
	MaxSSEEventBytes int64 `yaml:"max_sse_event_bytes"`
	// MaxRequestBytes caps one client request body (default 4 MiB). A larger
	// body is refused with 413 before any of it reaches a backend.
	MaxRequestBytes int64 `yaml:"max_request_bytes"`
}

// Limits is LimitsConfig with every default filled in.
type Limits struct {
	MaxToolsListBytes int64
	MaxToolsPerServer int64
	MaxResponseBytes  int64
	MaxSSEEventBytes  int64
	MaxRequestBytes   int64
}

// DefaultLimits returns the limits used when the config has no limits: block.
func DefaultLimits() Limits {
	return Limits{
		MaxToolsListBytes: DefaultMaxToolsListBytes,
		MaxToolsPerServer: DefaultMaxToolsPerServer,
		MaxResponseBytes:  DefaultMaxResponseBytes,
		MaxSSEEventBytes:  DefaultMaxSSEEventBytes,
		MaxRequestBytes:   DefaultMaxRequestBytes,
	}
}

// EffectiveLimits returns the configured limits with defaults for unset fields.
func (c *Config) EffectiveLimits() Limits {
	l := DefaultLimits()
	if c == nil || c.Limits == nil {
		return l
	}
	for _, f := range []struct {
		dst *int64
		v   int64
	}{
		{&l.MaxToolsListBytes, c.Limits.MaxToolsListBytes},
		{&l.MaxToolsPerServer, c.Limits.MaxToolsPerServer},
		{&l.MaxResponseBytes, c.Limits.MaxResponseBytes},
		{&l.MaxSSEEventBytes, c.Limits.MaxSSEEventBytes},
		{&l.MaxRequestBytes, c.Limits.MaxRequestBytes},
	} {
		if f.v > 0 {
			*f.dst = f.v
		}
	}
	return l
}

func (l *LimitsConfig) validate() error {
	for _, f := range []struct {
		name string
		v    int64
	}{
		{"max_tools_list_bytes", l.MaxToolsListBytes},
		{"max_tools_per_server", l.MaxToolsPerServer},
		{"max_response_bytes", l.MaxResponseBytes},
		{"max_sse_event_bytes", l.MaxSSEEventBytes},
		{"max_request_bytes", l.MaxRequestBytes},
	} {
		if f.v < 0 {
			return fmt.Errorf("limits.%s must not be negative (got %d)", f.name, f.v)
		}
		if f.v > MaxLimitValue {
			return fmt.Errorf("limits.%s must be at most %d (got %d)", f.name, MaxLimitValue, f.v)
		}
	}
	return nil
}

// CacheConfig sizes the shared response cache. Zero values take defaults
// (max_entries 1000, default_ttl 60s, max_body_bytes 262144).
type CacheConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxEntries bounds the LRU; the least recently used entry is evicted
	// past this point.
	MaxEntries int `yaml:"max_entries"`
	// DefaultTTL applies to cached tools that do not set their own ttl.
	DefaultTTL Duration `yaml:"default_ttl"`
	// MaxBodyBytes skips caching responses larger than this, so one huge
	// result cannot push everything else out of a bounded cache.
	MaxBodyBytes int `yaml:"max_body_bytes"`
	// PurgeOnReload empties the cache on every config reload. Off by default:
	// entries are keyed by server, tool, client, and arguments, so a reload
	// that changes policy cannot serve a newly-denied call (policy is
	// evaluated before the cache is consulted). Turn it on when backends
	// change behaviour under the same tool name.
	PurgeOnReload bool `yaml:"purge_on_reload"`
}

// ServerCacheConfig opts individual tools on one server into response caching.
// Caching is deny-by-default: a tool absent from Tools is never cached.
type ServerCacheConfig struct {
	// Tools maps tool name to its cache rule. An empty rule uses the global
	// default_ttl.
	Tools map[string]CacheRule `yaml:"tools"`
}

// CacheRule is the per-tool cache policy.
type CacheRule struct {
	// TTL is how long a response for this tool stays fresh (default: the
	// global cache.default_ttl).
	TTL Duration `yaml:"ttl"`
}

// TracingConfig configures OpenTelemetry (OTLP) distributed tracing. When
// enabled, mcpx emits one root span per request with child spans for policy
// evaluation and the backend call, and propagates W3C trace context to
// instrumented HTTP backends. When disabled (the default) tracing is a
// near-zero-cost no-op. Zero values take defaults: exporter "otlp",
// service_name "mcpx", sample_ratio 1.0, insecure true.
type TracingConfig struct {
	Enabled bool `yaml:"enabled"`
	// Exporter selects the span exporter: "otlp" (default, OTLP over HTTP) or
	// "stdout" (prints spans to stdout, for local debugging).
	Exporter string `yaml:"exporter"`
	// Endpoint is the OTLP/HTTP collector address (host:port, default port
	// 4318). Required when exporter is "otlp".
	Endpoint string `yaml:"endpoint"`
	// ServiceName is reported as service.name on every span (default "mcpx").
	ServiceName string `yaml:"service_name"`
	// SampleRatio is the head-based sampling probability in [0,1] (default 1.0,
	// sample everything). Applied via a parent-based ratio sampler.
	SampleRatio *float64 `yaml:"sample_ratio"` // pointer so 0.0 is distinguishable from unset
	// Insecure sends OTLP over plain HTTP instead of HTTPS (default true, for
	// local collectors). Set false to use TLS.
	Insecure *bool `yaml:"insecure"` // pointer so false is distinguishable from unset
	// Headers are extra HTTP headers sent to the OTLP collector, e.g. an
	// authorization header for a hosted backend.
	Headers map[string]string `yaml:"headers"`
}

// CircuitBreakerConfig tunes the per-backend circuit breaker. Zero values
// take defaults (threshold 5, cooldown 30s, half_open_max 1).
type CircuitBreakerConfig struct {
	Enabled          bool     `yaml:"enabled"`
	FailureThreshold int      `yaml:"failure_threshold"` // consecutive failures that open the breaker
	Cooldown         Duration `yaml:"cooldown"`          // open -> half-open delay
	HalfOpenMax      int      `yaml:"half_open_max"`     // probes admitted while half-open
}

// ClientConfig narrows what an authenticated client may do, per server.
// The effective decision is the intersection of the server policy and the
// client's override: BOTH must allow a call. Client names come from auth
// (named credentials for bearer/api_key, the identity claim for OAuth);
// a client with no entry here gets the server baseline policy.
type ClientConfig struct {
	Servers map[string]*Policy `yaml:"servers"`
}

// InspectionConfig controls response-level inspection of tools/list payloads.
type InspectionConfig struct {
	// ToolIntegrity pins tool schemas and reacts to mutation:
	// "off" (default), "warn" (log only), or "enforce" (drop changed tools).
	ToolIntegrity string `yaml:"tool_integrity"`
	// FilterToolsList removes policy-denied tools from tools/list responses
	// so clients never see tools they are not permitted to call.
	FilterToolsList bool `yaml:"filter_tools_list"`
	// ToolsListTimeout bounds how long the gateway waits for a backend to
	// deliver a tools/list reply it must inspect (default 30s). A reply that
	// is not complete by then is blocked.
	ToolsListTimeout Duration `yaml:"tools_list_timeout"`
	// DLP detects and redacts secrets and PII in tool arguments and results.
	DLP *DLPConfig `yaml:"dlp"`
	// ToolResults scans tools/call replies for hidden Unicode, injection and
	// directive phrases, exfiltration instructions and encoded blobs:
	// "off" (default), "warn" (audit-log findings, forward the reply) or
	// "enforce" (replace a flagged or unreadable reply with a JSON-RPC
	// error). A best-effort filter, not a guarantee.
	ToolResults string `yaml:"tool_results"`
	// MaxResultScanBytes is the largest tools/call reply, or SSE event, that
	// is scanned (default 256 KiB, never above limits.max_response_bytes). A
	// larger one is blocked in enforce mode and forwarded unscanned, with an
	// audit note, in warn mode.
	MaxResultScanBytes int64 `yaml:"max_result_scan_bytes"`
}

// DefaultMaxResultScanBytes is the default for inspection.max_result_scan_bytes.
const DefaultMaxResultScanBytes = 256 << 10

// EffectiveMaxResultScanBytes returns the scan cap, applying the default.
func (i *InspectionConfig) EffectiveMaxResultScanBytes() int64 {
	if i == nil || i.MaxResultScanBytes <= 0 {
		return DefaultMaxResultScanBytes
	}
	return i.MaxResultScanBytes
}

// ServerConfig defines a backend MCP server.
type ServerConfig struct {
	Name string `yaml:"name"`
	// URL is the MCP endpoint for http/sse. For openapi it is the REST API's
	// base URL, defaulting to the first entry of the spec's servers list.
	URL       string `yaml:"url"`
	Transport string `yaml:"transport"` // "http" (default), its alias "sse" (SSE streams are auto-detected per response), "stdio", or "openapi"
	// Headers are set on every request forwarded to this backend, replacing
	// any client-supplied header of the same name, so backend credentials
	// stay in the gateway: clients never see or need them. Values may use
	// secret references (${env:NAME}, ${file:PATH}). For openapi they are
	// sent on every upstream REST API call. http/sse/openapi only.
	Headers map[string]string `yaml:"headers"`
	// TLS configures the connection to an https backend: a private CA, a
	// client certificate for mutual TLS, and verification settings.
	// http/sse/openapi only, and only with an https url.
	TLS *BackendTLSConfig `yaml:"tls"`
	// OpenAPI turns a REST API into an MCP server inside the gateway: every
	// operation in the spec becomes a tool. Required with transport
	// "openapi", invalid otherwise.
	OpenAPI *OpenAPIConfig `yaml:"openapi"`
	// Stdio transport: the gateway spawns Command as a child process and
	// speaks newline-delimited JSON-RPC over its stdin/stdout. One shared
	// process serves all gateway clients.
	Command string            `yaml:"command"` // stdio only: executable to spawn
	Args    []string          `yaml:"args"`    // stdio only: arguments for Command
	Env     map[string]string `yaml:"env"`     // stdio only: extra environment for the child (values may use secret references)
	// InheritEnv, when false, starts the child from a minimal environment
	// (PATH, HOME, plus EnvAllow and Env) instead of the gateway's whole
	// environment. Unset or true keeps today's behavior.
	InheritEnv     *bool    `yaml:"inherit_env"`     // stdio only
	EnvAllow       []string `yaml:"env_allow"`       // stdio only: variable names to copy from the gateway when inherit_env is false
	WorkDir        string   `yaml:"workdir"`         // stdio only: working directory for the child
	RequestTimeout Duration `yaml:"request_timeout"` // how long to wait for the backend's reply to one request (default 30s); see docs/transports.md#timeouts
	Policy         *Policy  `yaml:"policy"`
	// Cache names the tools on this server whose responses may be cached.
	// Ignored unless the top-level cache section is enabled.
	Cache *ServerCacheConfig `yaml:"cache"`
}

// OpenAPIConfig describes a REST API to expose as MCP tools. Tool names are
// the operationIds (sanitized), or method_path for operations without one,
// so policy allow/deny lists, argument rules, and cache rules refer to them
// like any other tool. Operation filters use glob patterns ("list*").
type OpenAPIConfig struct {
	// Spec is the OpenAPI 3.x document (JSON or YAML): a file path, or an
	// http(s):// URL the gateway fetches. A relative path is resolved
	// against the directory of the config file. The spec is re-read (or
	// re-fetched) on every config reload.
	Spec string `yaml:"spec"`
	// IncludeOperations, when set, exposes only operations whose tool name
	// or operationId matches one of these patterns.
	IncludeOperations []string `yaml:"include_operations"`
	// ExcludeOperations hides matching operations.
	ExcludeOperations []string `yaml:"exclude_operations"`
	// IncludeTags, when set, exposes only operations with one of these tags.
	IncludeTags []string `yaml:"include_tags"`
	// ExcludeTags hides operations with any of these tags.
	ExcludeTags []string `yaml:"exclude_tags"`
	// Methods limits tools to these HTTP methods; ["GET"] exposes a
	// read-only view of the API.
	Methods []string `yaml:"methods"`
	// MaxResponseBytes caps the API response returned to the client
	// (default 1 MiB); longer responses are truncated with a note.
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// AllowHTTPSpec permits fetching spec over plain http from a host that
	// is not loopback. Off by default: tool names and descriptions come from
	// the spec, so anyone on the network path could poison them.
	AllowHTTPSpec bool `yaml:"allow_http_spec"`
	// AllowInternalRedirects lets a spec URL redirect to another host that
	// is an internal address (loopback, private, link-local such as the
	// cloud metadata address 169.254.169.254, and their IPv6 forms). Off by
	// default: the redirect target is chosen by whoever controls the spec
	// host, not by the operator, so following it would let that host make
	// the gateway send requests into its own network (SSRF). Redirects to
	// the host named in spec are always allowed.
	AllowInternalRedirects bool `yaml:"allow_internal_redirects"`

	// Parsed is the loaded spec, filled in by Validate so the gateway does
	// not read the file a second time.
	Parsed *openapi.Spec `yaml:"-"`
}

// Filter returns the operation filter for this API.
func (o *OpenAPIConfig) Filter() openapi.Filter {
	return openapi.Filter{
		IncludeOperations: o.IncludeOperations,
		ExcludeOperations: o.ExcludeOperations,
		IncludeTags:       o.IncludeTags,
		ExcludeTags:       o.ExcludeTags,
		Methods:           o.Methods,
	}
}

// MaxOpenAPISpecBytes caps an OpenAPI document fetched from a URL (local
// files are not capped), so a misbehaving server cannot exhaust the
// gateway's memory at load time.
const MaxOpenAPISpecBytes = 16 << 20

// openAPIFetchTimeout bounds fetching a spec from a URL.
var openAPIFetchTimeout = 30 * time.Second

// IsSpecURL reports whether an openapi.spec value is an http(s) URL rather
// than a file path.
func IsSpecURL(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// Load reads the spec this section names, applying its fetch options.
func (o *OpenAPIConfig) Load() (*openapi.Spec, error) {
	return loadOpenAPISpec(o.Spec, specFetchOptions{allowHTTP: o.AllowHTTPSpec, allowInternalRedirects: o.AllowInternalRedirects})
}

// specFetchOptions are the openapi settings that govern fetching a spec URL.
type specFetchOptions struct {
	allowHTTP              bool
	allowInternalRedirects bool
}

// loadOpenAPISpec reads and parses an OpenAPI document from a file path or
// an http(s) URL. YAML documents are converted to JSON first; JSON is valid
// YAML, so either format works.
//
// A URL that is plain http and not loopback is refused unless allowHTTP is
// set; the same rule applies to every redirect.
func loadOpenAPISpec(path string, opts specFetchOptions) (*openapi.Spec, error) {
	var data []byte
	var err error
	if IsSpecURL(path) {
		data, err = fetchOpenAPISpec(path, opts)
		path = redactSpecURL(path)
	} else {
		data, err = os.ReadFile(path) //nolint:gosec // operator-supplied config path/command
	}
	if err != nil {
		return nil, fmt.Errorf("reading openapi spec: %w", err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] != '{' {
		var doc any
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("parsing openapi spec %s: %w", path, err)
		}
		if trimmed, err = json.Marshal(jsonCompatible(doc)); err != nil {
			return nil, fmt.Errorf("converting openapi spec %s to JSON: %w", path, err)
		}
	}
	spec, err := openapi.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return spec, nil
}

// fetchOpenAPISpec downloads a spec. It requires a 200 response and
// rejects bodies over MaxOpenAPISpecBytes instead of truncating them.
// Errors name the URL without credentials or query string.
func fetchOpenAPISpec(rawURL string, opts specFetchOptions) ([]byte, error) {
	allowHTTP := opts.allowHTTP
	shown := redactSpecURL(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid spec URL %s", shown)
	}
	if u.User != nil {
		return nil, fmt.Errorf("spec URL %s: credentials in the URL are not supported", shown)
	}
	if err := checkSpecScheme(u, allowHTTP); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid spec URL %s", shown)
	}
	req.Header.Set("Accept", "application/json, application/yaml;q=0.9, */*;q=0.5")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = specProxy(allowHTTP, http.ProxyFromEnvironment)
	checkRedirect := specRedirectPolicy(allowHTTP)
	if !opts.allowInternalRedirects {
		d := newSpecDialer(u.Hostname())
		transport.Proxy = d.wrapProxy(transport.Proxy)
		transport.DialContext = d.DialContext
		checkRedirect = d.wrapRedirectPolicy(checkRedirect)
	}
	client := &http.Client{Timeout: openAPIFetchTimeout, Transport: transport, CheckRedirect: checkRedirect}
	resp, err := client.Do(req)
	if err != nil {
		// *url.Error repeats the full URL; report only the cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("fetching %s: %v", shown, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching %s: unexpected status %s", shown, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxOpenAPISpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %v", shown, err)
	}
	if len(data) > MaxOpenAPISpecBytes {
		return nil, fmt.Errorf("fetching %s: spec is larger than %d bytes", shown, MaxOpenAPISpecBytes)
	}
	return data, nil
}

// specRedirectPolicy limits redirects while fetching a spec, refuses a
// downgrade from https to http (which would silently drop TLS protection),
// and applies checkSpecScheme to every hop.
func specRedirectPolicy(allowHTTP bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("stopped after 5 redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect from https to %s", redactSpecURL(req.URL.String()))
		}
		return checkSpecScheme(req.URL, allowHTTP)
	}
}

// specLookupNetIP resolves redirect hosts while fetching a spec; tests
// replace it.
var specLookupNetIP = net.DefaultResolver.LookupNetIP

// specDialer keeps a spec fetch from being redirected into an internal
// network. The spec URL's own host is trusted (the operator named it), and
// so is each proxy the environment selects (the operator configured it);
// every other host must resolve only to public addresses, both when the
// redirect is checked and when the connection is made, so a second DNS
// answer cannot swap in an internal address. Through a proxy, the proxy
// resolves the target itself and only the redirect check applies.
type specDialer struct {
	guard *egress.Guard
	dial  func(ctx context.Context, network, addr string) (net.Conn, error) // proxy dials; nil: net.Dialer

	mu       sync.Mutex
	proxies  map[string]bool                       // host:port of proxies in use, as the transport dials them
	proxyFor func(*http.Request) (*url.URL, error) // set by wrapProxy
}

func newSpecDialer(specHost string) *specDialer {
	d := &specDialer{proxies: make(map[string]bool)}
	d.guard = &egress.Guard{
		LookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return specLookupNetIP(ctx, network, host)
		},
	}
	d.guard.Trust(specHost)
	return d
}

func (d *specDialer) dialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.dial != nil {
		return d.dial
	}
	nd := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return nd.DialContext
}

// wrapProxy records the address of every proxy the transport is told to
// use, so DialContext can connect to it. The address is spelled the way
// net/http dials a proxy (canonicalAddr: IDNA to ASCII, default port by
// scheme).
func (d *specDialer) wrapProxy(p func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	d.proxyFor = p
	return func(req *http.Request) (*url.URL, error) {
		pu, err := p(req)
		if err == nil && pu != nil {
			host := pu.Hostname()
			if a, err := idna.Lookup.ToASCII(host); err == nil {
				host = a
			}
			port := pu.Port()
			if port == "" {
				port = map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[strings.ToLower(pu.Scheme)]
			}
			d.mu.Lock()
			d.proxies[net.JoinHostPort(host, port)] = true
			d.mu.Unlock()
		}
		return pu, err
	}
}

// DialContext dials a proxy as given and every other address through the
// guard.
func (d *specDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	proxy := d.proxies[addr]
	d.mu.Unlock()
	if proxy {
		return d.dialer()(ctx, network, addr)
	}
	conn, err := d.guard.DialContext(ctx, network, addr)
	if errors.Is(err, egress.ErrInternal) {
		return nil, internalRedirectError(err)
	}
	return conn, err
}

// wrapRedirectPolicy refuses a redirect to an internal host before any
// other redirect rule, so the error names the more serious problem. When
// the redirect will go through a proxy, the proxy resolves the name (the
// gateway may have no DNS for it), so only IP literals and "localhost"
// names are checked.
func (d *specDialer) wrapRedirectPolicy(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		var err error
		if pu, perr := d.proxyFor(req); perr == nil && pu != nil {
			_, err = d.guard.CheckLiteral(req.URL.Hostname())
		} else {
			err = d.guard.CheckHost(req.Context(), req.URL.Hostname())
		}
		if err != nil {
			if errors.Is(err, egress.ErrInternal) {
				return fmt.Errorf("refusing redirect to %s: %w", redactSpecURL(req.URL.String()), internalRedirectError(err))
			}
			return fmt.Errorf("refusing redirect to %s: %v", redactSpecURL(req.URL.String()), err)
		}
		return next(req, via)
	}
}

func internalRedirectError(err error) error {
	return fmt.Errorf("%w (set openapi.allow_internal_redirects: true if the spec host is trusted to send the gateway there)", err)
}

// specProxy keeps plain-http spec fetches off HTTP proxies unless
// allowHTTP is set. Such a fetch only passed checkSpecScheme because its
// host is loopback; Go's environment proxy rules bypass the proxy for fewer
// spellings of loopback ("localhost" exactly, IP literals) than
// isLoopbackHost accepts, so "LOCALHOST" or "localhost." would otherwise
// leave the machine in plaintext. https fetches use the environment proxy.
func specProxy(allowHTTP bool, env func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		if !allowHTTP && strings.EqualFold(req.URL.Scheme, "http") {
			return nil, nil
		}
		return env(req)
	}
}

// checkSpecScheme refuses a plain-http spec URL on a non-loopback host
// unless allowHTTP is set. The spec supplies the tool names, descriptions
// and schemas served to MCP clients, so an unauthenticated fetch lets a
// network attacker inject instructions into them (tool poisoning).
func checkSpecScheme(u *url.URL, allowHTTP bool) error {
	if !strings.EqualFold(u.Scheme, "http") || allowHTTP || isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("refusing to fetch spec %s over plain http: anyone on the network path could rewrite the tools it defines; use https, or set openapi.allow_http_spec: true", redactSpecURL(u.String()))
}

// isLoopbackHost reports whether host is "localhost" or a loopback IP
// literal. Other names are not trusted: DNS could answer anything.
// "localhost" relies on the hosts file mapping it to loopback (RFC 6761
// §6.3); the fully qualified "localhost." is refused because it may be
// sent to DNS.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// redactSpecURL hides userinfo and the query string, which often carry
// credentials, so a spec URL is safe to log.
func redactSpecURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid URL>"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "REDACTED"
	}
	u.Fragment = ""
	return u.String()
}

// jsonCompatible rewrites decoded YAML into values encoding/json accepts:
// mappings with non-string keys (an unquoted response code like 200) get
// their keys stringified.
func jsonCompatible(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			x[k] = jsonCompatible(val)
		}
		return x
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = jsonCompatible(val)
		}
		return out
	case []any:
		for i, val := range x {
			x[i] = jsonCompatible(val)
		}
		return x
	default:
		return v
	}
}

// Policy defines tool-level access control for a server.
type Policy struct {
	ReadOnly   bool                `yaml:"read_only"`
	AllowTools []string            `yaml:"allow_tools"`
	DenyTools  []string            `yaml:"deny_tools"`
	ToolRules  map[string]ToolRule `yaml:"tool_rules"` // per-tool argument constraints
}

// ToolRule constrains the arguments a tool may be called with.
type ToolRule struct {
	Args map[string]ArgRule `yaml:"args"`
}

// ArgRule is a deterministic constraint on a single top-level tool argument.
// Multiple constraints on the same argument are ANDed. Rules only constrain
// the arguments they name: an absent argument passes unless Required is set.
// Scalar values are compared as strings (bools as "true"/"false", numbers in
// their shortest decimal form); a rule that targets a non-scalar value
// (object, array, null) denies the call — what cannot be compared cannot be
// allowed. Prefix is a literal string check: no path canonicalization is
// performed.
type ArgRule struct {
	Equals   *string  `yaml:"equals"` // pointer so "" is distinguishable from unset
	OneOf    []string `yaml:"one_of"`
	Prefix   string   `yaml:"prefix"`
	Suffix   string   `yaml:"suffix"`
	Regex    string   `yaml:"regex"`
	Required bool     `yaml:"required"`
}

// AuthConfig defines authentication settings.
type AuthConfig struct {
	Enabled bool         `yaml:"enabled"`
	Type    string       `yaml:"type"`   // "bearer", "api_key", "none", "oauth"
	Token   string       `yaml:"token"`  // single shared token for bearer/api_key (identifies as client "default")
	Header  string       `yaml:"header"` // for api_key auth (default: X-API-Key)
	OAuth   *OAuthConfig `yaml:"oauth"`  // for oauth (OAuth 2.1 resource server)
	// Clients lists named credentials for bearer/api_key auth so requests
	// carry a client identity (used by per-client policies and audit logs).
	// May be combined with Token, which matches as client "default".
	Clients []ClientCredential `yaml:"clients"`
	// IdentityClaim is the JWT claim used as the client identity for oauth
	// (default "sub").
	IdentityClaim string `yaml:"identity_claim"`
}

// OpsConfig configures the operational endpoints /health, /servers and
// /metrics.
type OpsConfig struct {
	// RequireAuth puts the three endpoints behind the same auth as /mcp/
	// (bearer, api_key or oauth). Default false: they are open, so a
	// Prometheus scraper needs no credentials. The OAuth protected resource
	// metadata route stays open either way, as clients read it before they
	// have a token. Needs auth.enabled with a type other than "none".
	RequireAuth bool `yaml:"require_auth"`
}

// ClientCredential is a named bearer/api_key token.
type ClientCredential struct {
	Name  string `yaml:"name"`
	Token string `yaml:"token"`
}

// OAuthConfig configures the gateway as an OAuth 2.1 protected resource server,
// per the MCP authorization spec. Inbound JWT access tokens are validated for
// signature, expiry, and — critically — audience (RFC 8707): a token MUST list
// this resource in its aud claim or it is rejected. Tokens are never forwarded
// upstream.
type OAuthConfig struct {
	// Resource is this gateway's canonical resource identifier (an https URL),
	// the value an access token's aud claim MUST contain.
	Resource string `yaml:"resource"`
	// AuthorizationServers lists trusted issuer URLs advertised in the
	// RFC 9728 Protected Resource Metadata document.
	AuthorizationServers []string `yaml:"authorization_servers"`
	// JWKSURI is the authorization server's JSON Web Key Set endpoint used to
	// verify token signatures (RSA, RSA-PSS, ECDSA or Ed25519 keys; see
	// SupportedJWTAlgorithms and Algorithms).
	JWKSURI string `yaml:"jwks_uri"`
	// Issuer, when set, is validated against the token's iss claim.
	Issuer string `yaml:"issuer"`
	// Algorithms restricts the accepted JWS signature algorithms (default:
	// all of SupportedJWTAlgorithms). Whatever is allowed here, a token is
	// only verified with a JWKS key whose type matches its algorithm.
	Algorithms []string `yaml:"algorithms"`
}

// SupportedJWTAlgorithms are the asymmetric JWS algorithms OAuth mode can
// verify. HMAC (HS*) and "none" are deliberately absent: a resource server
// verifying with a shared secret could forge tokens itself.
var SupportedJWTAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// AuditConfig defines audit logging settings.
type AuditConfig struct {
	Enabled bool   `yaml:"enabled"`
	Output  string `yaml:"output"` // "stdout" (default) or "file"; any other value writes to stdout
	Path    string `yaml:"path"`   // file path when output is "file"
}

// RateLimitConfig defines rate limiting settings.
type RateLimitConfig struct {
	Enabled   bool    `yaml:"enabled"`
	RPS       float64 `yaml:"rps"`
	Burst     int     `yaml:"burst"`
	PerTool   bool    `yaml:"per_tool"`
	ToolRPS   float64 `yaml:"tool_rps"`
	ToolBurst int     `yaml:"tool_burst"`
}

// CORSConfig defines CORS settings for browser-based MCP clients.
type CORSConfig struct {
	Enabled        bool     `yaml:"enabled"`
	AllowedOrigins []string `yaml:"allowed_origins"`
	AllowedMethods []string `yaml:"allowed_methods"`
	AllowedHeaders []string `yaml:"allowed_headers"`
	MaxAge         string   `yaml:"max_age"`
}

// validate rejects blank allowed_methods and allowed_headers entries. Each
// list is sent as one comma-separated header, so a blank entry would become
// an empty value or a dangling comma. A disabled block is not checked: its
// lists are not used.
func (c *CORSConfig) validate() error {
	if c == nil || !c.Enabled {
		return nil
	}
	for _, f := range []struct {
		key  string
		list []string
	}{
		{"cors.allowed_methods", c.AllowedMethods},
		{"cors.allowed_headers", c.AllowedHeaders},
	} {
		for i, v := range f.list {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("%s[%d]: entry is empty; remove it, or leave %s out to use the default", f.key, i, f.key)
			}
		}
	}
	return nil
}

// Load reads and validates configuration from a YAML file.
func Load(path string) (*Config, error) {
	return load(path, false)
}

// LoadSkippingSpecURLs loads a config like Load but does not fetch openapi
// specs given as URLs (those servers keep an empty URL and no parsed
// spec). For tools such as mcpx scan that inspect a config without running
// openapi backends and must not depend on the network.
func LoadSkippingSpecURLs(path string) (*Config, error) {
	return load(path, true)
}

func load(path string, skipSpecFetch bool) (*Config, error) {
	started := time.Now()
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path/command
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	cfg := &Config{
		Listen:        ":8080", // default
		loadStarted:   started,
		skipSpecFetch: skipSpecFetch,
	}

	// Unknown keys are errors: in a security gateway a typo such as
	// deny_toolz must not silently leave a tool callable (#82). An empty
	// file (io.EOF) keeps the defaults.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}
	if err := rejectExtraDocuments(dec); err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	// OpenAPI spec paths are relative to the config file, so a config and
	// its specs can move together. URLs are left as they are.
	for i := range cfg.Servers {
		if o := cfg.Servers[i].OpenAPI; o != nil && o.Spec != "" && !IsSpecURL(o.Spec) && !filepath.IsAbs(o.Spec) {
			o.Spec = filepath.Join(filepath.Dir(path), o.Spec)
		}
	}

	// Resolve secret references before validation so checks (non-empty
	// tokens, header values free of CR/LF) see the real values.
	if err := cfg.resolveSecrets(); err != nil {
		return nil, fmt.Errorf("resolving secrets: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating config: %w", err)
	}

	return cfg, nil
}

// errMultiDocument is returned for a config file that holds settings in more
// than one YAML document.
var errMultiDocument = errors.New("more than one YAML document: mcpx reads a single document, so remove the document separator (--- or ...) and keep every setting in one document")

// rejectExtraDocuments reads what is left in dec after the config document
// and fails if any later document holds content. Only one document is
// decoded into the config, so settings after a "---" separator (an auth
// block, say) would otherwise be dropped without a word (#192).
//
// A later document that is empty is allowed: a file that ends in "---", or
// has only comments after it, carries no settings that could be lost. So is
// a plain YAML null ("~" or "null"). Everything else is an error, including
// "{}", a tagged null ("!!null") and a document that does not parse. The
// error gives the line and never the content, which may hold secrets.
func rejectExtraDocuments(dec *yaml.Decoder) error {
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			// The yaml error is not passed on: the file is rejected either
			// way, and the message stays free of file content. This covers
			// only errors found here. The scanner reads ahead, so some
			// broken later documents (a tab indent, bad UTF-8) already
			// failed the decode of the first document with a yaml error.
			return errMultiDocument
		}
		if isEmptyDocument(&doc) {
			continue
		}
		line := doc.Line
		if len(doc.Content) > 0 {
			line = doc.Content[0].Line
		}
		return fmt.Errorf("%w (a later document with content starts at line %d)", errMultiDocument, line)
	}
}

// isEmptyDocument reports whether doc holds nothing: no node, or an untagged
// null scalar written as nothing, "~" or "null". A tagged scalar is not
// empty: "!!null some text" resolves to null but carries text.
func isEmptyDocument(doc *yaml.Node) bool {
	if len(doc.Content) != 1 {
		return false
	}
	n := doc.Content[0]
	if n.Kind != yaml.ScalarNode || n.Tag != "!!null" || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	return n.Value == "" || n.Value == "~" || strings.EqualFold(n.Value, "null")
}

// LoadStarted reports when Load began reading the config file. Loads can
// take a while (spec URLs are fetched), so concurrent reloads compare it to
// avoid applying an older file over a newer one.
func (c *Config) LoadStarted() time.Time { return c.loadStarted }

// Validate checks the configuration for errors.
func (c *Config) Validate() error {
	if c.Listen == "" {
		return fmt.Errorf("listen address is required")
	}
	if _, err := hostcheck.New(c.AllowedHosts); err != nil {
		return fmt.Errorf("allowed_hosts: %w", err)
	}
	if _, err := clientip.New(c.TrustedProxies); err != nil {
		return err
	}
	if err := c.CORS.validate(); err != nil {
		return err
	}

	for i, srv := range c.Servers {
		if srv.Name == "" {
			return fmt.Errorf("server %d: name is required", i)
		}
		if srv.OpenAPI != nil && srv.Transport != "openapi" {
			return fmt.Errorf("server %q: openapi is only valid with transport \"openapi\"", srv.Name)
		}
		switch srv.Transport {
		case "":
			c.Servers[i].Transport = "http"
			fallthrough
		case "http", "sse":
			// valid; "sse" is an alias of "http" — streaming responses are
			// detected per-response via Content-Type, not per-server.
			if srv.URL == "" {
				return fmt.Errorf("server %q: url is required", srv.Name)
			}
			if srv.Command != "" {
				return fmt.Errorf("server %q: command is only valid with transport \"stdio\"", srv.Name)
			}
			if srv.InheritEnv != nil || len(srv.EnvAllow) > 0 {
				return fmt.Errorf("server %q: inherit_env and env_allow are only valid with transport \"stdio\"", srv.Name)
			}
			if err := validateHeaders(srv.Headers, fmt.Sprintf("server %q: headers", srv.Name)); err != nil {
				return err
			}
			if srv.TLS != nil {
				if !strings.HasPrefix(strings.ToLower(srv.URL), "https://") {
					return fmt.Errorf("server %q: tls requires an https:// url (got %q)", srv.Name, srv.URL)
				}
				// Building loads the CA and key pair, so a missing file or
				// mismatched cert/key fails the load (or reload), not the
				// first request.
				if _, err := srv.TLS.ClientConfig(); err != nil {
					return fmt.Errorf("server %q: tls: %w", srv.Name, err)
				}
			}
		case "stdio":
			if srv.Command == "" {
				return fmt.Errorf("server %q: command is required with transport \"stdio\"", srv.Name)
			}
			if srv.URL != "" {
				return fmt.Errorf("server %q: url must not be set with transport \"stdio\"", srv.Name)
			}
			if srv.TLS != nil {
				return fmt.Errorf("server %q: tls is only valid with transport \"http\" or \"sse\"", srv.Name)
			}
			if len(srv.Headers) > 0 {
				return fmt.Errorf("server %q: headers are only valid with transport \"http\" or \"sse\" (use env to pass credentials to a stdio server)", srv.Name)
			}
			for k, v := range srv.Env {
				if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
					return fmt.Errorf("server %q: env: invalid entry %q (names must be non-empty without '=' or NUL; values must not contain NUL)", srv.Name, k)
				}
			}
			for _, k := range srv.EnvAllow {
				if k == "" || strings.ContainsAny(k, "=*?\x00") {
					return fmt.Errorf("server %q: env_allow: invalid name %q (exact names only: non-empty, without '=', wildcards or NUL)", srv.Name, k)
				}
			}
			if len(srv.EnvAllow) > 0 && (srv.InheritEnv == nil || *srv.InheritEnv) {
				return fmt.Errorf("server %q: env_allow has no effect unless inherit_env is false", srv.Name)
			}
		case "openapi":
			if err := c.validateOpenAPIServer(i); err != nil {
				return err
			}
		default:
			return fmt.Errorf("server %q: transport must be \"http\", \"sse\", \"stdio\", or \"openapi\" (got %q)", srv.Name, srv.Transport)
		}
		if srv.RequestTimeout < 0 {
			return fmt.Errorf("server %q: request_timeout must not be negative", srv.Name)
		}
		if err := validatePolicy(srv.Policy, fmt.Sprintf("server %q", srv.Name)); err != nil {
			return err
		}
		if srv.Cache != nil {
			for tool, rule := range srv.Cache.Tools {
				if tool == "" {
					return fmt.Errorf("server %q: cache.tools: tool name must not be empty", srv.Name)
				}
				if rule.TTL < 0 {
					return fmt.Errorf("server %q: cache.tools.%s.ttl must not be negative", srv.Name, tool)
				}
			}
		}
	}

	if c.Ops != nil && c.Ops.RequireAuth {
		if c.Auth == nil || !c.Auth.Enabled || c.Auth.Type == "none" || c.Auth.Type == "" {
			return fmt.Errorf("ops.require_auth needs auth.enabled with auth.type bearer, api_key or oauth")
		}
	}

	if c.Auth != nil && c.Auth.Enabled {
		switch c.Auth.Type {
		case "bearer", "api_key", "none", "oauth":
			// valid
		case "":
			// An enabled block with no type used to run with no auth at
			// all (#189). "none" is the explicit way to say that.
			return fmt.Errorf("auth.type is required when auth.enabled is true (\"bearer\", \"api_key\", \"oauth\" or \"none\")")
		default:
			return fmt.Errorf("auth.type must be \"bearer\", \"api_key\", \"oauth\", or \"none\" (got %q)", c.Auth.Type)
		}
		if (c.Auth.Type == "bearer" || c.Auth.Type == "api_key") && c.Auth.Token == "" && len(c.Auth.Clients) == 0 {
			return fmt.Errorf("auth.token or auth.clients is required when auth.type is %q", c.Auth.Type)
		}
		seen := make(map[string]bool, len(c.Auth.Clients))
		for i, cc := range c.Auth.Clients {
			if cc.Name == "" {
				return fmt.Errorf("auth.clients[%d]: name is required", i)
			}
			if cc.Token == "" {
				return fmt.Errorf("auth.clients[%d] (%q): token is required", i, cc.Name)
			}
			if seen[cc.Name] {
				return fmt.Errorf("auth.clients: duplicate client name %q", cc.Name)
			}
			seen[cc.Name] = true
		}
		if c.Auth.Type == "oauth" {
			if c.Auth.OAuth == nil {
				return fmt.Errorf("auth.oauth is required when auth.type is \"oauth\"")
			}
			if c.Auth.OAuth.Resource == "" {
				return fmt.Errorf("auth.oauth.resource is required (the audience tokens must be bound to)")
			}
			if c.Auth.OAuth.JWKSURI == "" {
				return fmt.Errorf("auth.oauth.jwks_uri is required to verify token signatures")
			}
			for _, a := range c.Auth.OAuth.Algorithms {
				if slices.Contains(SupportedJWTAlgorithms, a) {
					continue
				}
				return fmt.Errorf("auth.oauth.algorithms: unsupported algorithm %q (supported: %s)", a, strings.Join(SupportedJWTAlgorithms, ", "))
			}
		}
	}

	if c.RateLimit != nil && c.RateLimit.Enabled {
		// NaN and infinity are checked first: NaN fails no <= comparison,
		// so it would slip past the positive check below, and infinity is
		// no limit at all for someone who turned the limiter on.
		if math.IsNaN(c.RateLimit.RPS) || math.IsInf(c.RateLimit.RPS, 0) {
			return fmt.Errorf("rate_limit.rps must be a finite positive number (got %v); NaN and infinity are not a limit", c.RateLimit.RPS)
		}
		if c.RateLimit.RPS <= 0 {
			return fmt.Errorf("rate_limit.rps must be positive (got %.1f)", c.RateLimit.RPS)
		}
		if c.RateLimit.Burst <= 0 {
			return fmt.Errorf("rate_limit.burst must be positive (got %d)", c.RateLimit.Burst)
		}
		// tool_rps and tool_burst fall back to the global rps and burst when
		// unset (or 0), so only impossible values fail: a negative or
		// non-finite tool_rps, or a negative tool_burst.
		if math.IsNaN(c.RateLimit.ToolRPS) || math.IsInf(c.RateLimit.ToolRPS, 0) {
			return fmt.Errorf("rate_limit.tool_rps must be a finite number when set (got %v); NaN and infinity are not a limit", c.RateLimit.ToolRPS)
		}
		if c.RateLimit.ToolRPS < 0 {
			return fmt.Errorf("rate_limit.tool_rps must not be negative (got %v); leave it unset (or 0) to use rate_limit.rps", c.RateLimit.ToolRPS)
		}
		if c.RateLimit.ToolBurst < 0 {
			return fmt.Errorf("rate_limit.tool_burst must not be negative (got %d); leave it unset (or 0) to use rate_limit.burst", c.RateLimit.ToolBurst)
		}
	}

	if c.Limits != nil {
		if err := c.Limits.validate(); err != nil {
			return err
		}
	}

	if c.Inspection != nil {
		if c.Inspection.ToolsListTimeout < 0 {
			return fmt.Errorf("inspection.tools_list_timeout must not be negative")
		}
		switch c.Inspection.ToolResults {
		case "", "off", "warn", "enforce":
			// valid
		default:
			return fmt.Errorf("inspection.tool_results must be \"off\", \"warn\", or \"enforce\" (got %q)", c.Inspection.ToolResults)
		}
		if n := c.Inspection.MaxResultScanBytes; n < 0 || n > 1<<30 {
			return fmt.Errorf("inspection.max_result_scan_bytes must be between 0 and 1 GiB (got %d); 0 means the default", n)
		}
		switch c.Inspection.ToolIntegrity {
		case "", "off", "warn", "enforce":
			// valid
		default:
			return fmt.Errorf("inspection.tool_integrity must be \"off\", \"warn\", or \"enforce\" (got %q)", c.Inspection.ToolIntegrity)
		}
		if c.Inspection.DLP != nil {
			if err := c.Inspection.DLP.validate(); err != nil {
				return err
			}
		}
	}

	if cb := c.CircuitBreaker; cb != nil && cb.Enabled {
		if cb.FailureThreshold < 0 {
			return fmt.Errorf("circuit_breaker.failure_threshold must not be negative (got %d)", cb.FailureThreshold)
		}
		if cb.Cooldown < 0 {
			return fmt.Errorf("circuit_breaker.cooldown must not be negative")
		}
		if cb.HalfOpenMax < 0 {
			return fmt.Errorf("circuit_breaker.half_open_max must not be negative (got %d)", cb.HalfOpenMax)
		}
	}

	if tr := c.Tracing; tr != nil && tr.Enabled {
		switch tr.Exporter {
		case "", "otlp", "stdout":
			// valid; empty defaults to "otlp"
		default:
			return fmt.Errorf("tracing.exporter must be \"otlp\" or \"stdout\" (got %q)", tr.Exporter)
		}
		if tr.Exporter != "stdout" && tr.Endpoint == "" {
			return fmt.Errorf("tracing.endpoint is required when tracing.exporter is \"otlp\"")
		}
		if tr.SampleRatio != nil {
			// NaN compares false to both bounds, so check it before the range.
			if math.IsNaN(*tr.SampleRatio) {
				return fmt.Errorf("tracing.sample_ratio must be a number, not NaN")
			}
			if *tr.SampleRatio < 0 || *tr.SampleRatio > 1 {
				return fmt.Errorf("tracing.sample_ratio must be between 0.0 and 1.0 (got %v)", *tr.SampleRatio)
			}
		}
	}

	if ca := c.Cache; ca != nil && ca.Enabled {
		if ca.MaxEntries < 0 {
			return fmt.Errorf("cache.max_entries must not be negative (got %d)", ca.MaxEntries)
		}
		if ca.DefaultTTL < 0 {
			return fmt.Errorf("cache.default_ttl must not be negative")
		}
		if ca.MaxBodyBytes < 0 {
			return fmt.Errorf("cache.max_body_bytes must not be negative (got %d)", ca.MaxBodyBytes)
		}
	}

	// Client policy names are deliberately not checked against auth.clients:
	// OAuth identities (JWT subjects) are not enumerable in config.
	for name, cc := range c.Clients {
		if name == "" {
			return fmt.Errorf("clients: client name must not be empty")
		}
		for srv, p := range cc.Servers {
			if err := validatePolicy(p, fmt.Sprintf("clients.%s.servers.%s", name, srv)); err != nil {
				return err
			}
		}
	}

	return nil
}

// validateOpenAPIServer checks an openapi server, loading its spec so a bad
// document, an empty operation filter, or a missing base URL fails the load
// (or reload) instead of the first request. It fills in URL from the spec
// when unset and stores the parsed spec for the gateway.
func (c *Config) validateOpenAPIServer(i int) error {
	srv := &c.Servers[i]
	o := srv.OpenAPI
	if o == nil || o.Spec == "" {
		return fmt.Errorf("server %q: openapi.spec is required with transport \"openapi\"", srv.Name)
	}
	if srv.Command != "" || len(srv.Args) > 0 || len(srv.Env) > 0 || srv.WorkDir != "" || srv.InheritEnv != nil || len(srv.EnvAllow) > 0 {
		return fmt.Errorf("server %q: command, args, env, inherit_env, env_allow and workdir are only valid with transport \"stdio\"", srv.Name)
	}
	if o.MaxResponseBytes < 0 {
		return fmt.Errorf("server %q: openapi.max_response_bytes must not be negative", srv.Name)
	}
	for _, m := range o.Methods {
		switch strings.ToUpper(m) {
		case "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE":
		default:
			return fmt.Errorf("server %q: openapi.methods: unknown HTTP method %q", srv.Name, m)
		}
	}
	for _, list := range [][]string{o.IncludeOperations, o.ExcludeOperations} {
		for _, p := range list {
			if _, err := filepath.Match(p, ""); err != nil {
				return fmt.Errorf("server %q: openapi: invalid operation pattern %q", srv.Name, p)
			}
		}
	}
	if err := validateHeaders(srv.Headers, fmt.Sprintf("server %q: headers", srv.Name)); err != nil {
		return err
	}

	if o.AllowInternalRedirects && !IsSpecURL(o.Spec) {
		return fmt.Errorf("server %q: openapi.allow_internal_redirects only applies to a spec URL", srv.Name)
	}
	if o.AllowHTTPSpec && !IsSpecURL(o.Spec) {
		return fmt.Errorf("server %q: openapi.allow_http_spec only applies to an http:// spec URL", srv.Name)
	}
	if IsSpecURL(o.Spec) {
		if u, err := url.Parse(o.Spec); err == nil {
			if err := checkSpecScheme(u, o.AllowHTTPSpec); err != nil {
				return fmt.Errorf("server %q: %w", srv.Name, err)
			}
		}
	}
	if c.skipSpecFetch && IsSpecURL(o.Spec) {
		return nil // caller does not need the spec (mcpx scan)
	}
	spec, err := o.Load()
	if err != nil {
		return fmt.Errorf("server %q: %w", srv.Name, err)
	}
	fromSpec := srv.URL == ""
	if fromSpec {
		srv.URL = spec.ServerURL
		if IsSpecURL(o.Spec) {
			srv.URL = resolveSpecServerURL(o.Spec, spec.ServerURL)
			// A relative or missing servers entry points at wherever the
			// spec is hosted, often a docs site or CDN rather than the API.
			// Credentials are never sent to a host the spec only implies.
			if len(srv.Headers) > 0 && !isAbsoluteURL(spec.ServerURL) {
				return fmt.Errorf("server %q: headers are injected but the fetched spec has no absolute servers url (got %q); set url explicitly", srv.Name, spec.ServerURL)
			}
		}
	}
	u, err := url.Parse(srv.URL)
	if srv.URL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("server %q: url must be the API's absolute http(s) base URL (the spec's servers entry is %q)", srv.Name, spec.ServerURL)
	}
	if fromSpec && IsSpecURL(o.Spec) {
		if err := checkRemoteBaseURL(o.Spec, u, len(srv.Headers) > 0); err != nil {
			return fmt.Errorf("server %q: %w; set url explicitly", srv.Name, err)
		}
		// Store https://h, not https://h:443: the openapi server's redirect
		// guard compares hosts as strings.
		stripDefaultPort(u)
		srv.URL = u.String()
	}
	if srv.TLS != nil {
		if u.Scheme != "https" {
			return fmt.Errorf("server %q: tls requires an https:// url (got %q)", srv.Name, srv.URL)
		}
		if _, err := srv.TLS.ClientConfig(); err != nil {
			return fmt.Errorf("server %q: tls: %w", srv.Name, err)
		}
	}
	if _, err := spec.BuildTools(o.Filter()); err != nil {
		return fmt.Errorf("server %q: %w", srv.Name, err)
	}
	o.Parsed = spec
	return nil
}

// resolveSpecServerURL resolves a fetched spec's servers[0].url against the
// spec's own URL. OpenAPI 3.x lets a server url be relative "to the location
// where the OpenAPI document is being served", and a document without
// servers defaults to "/". The configured spec URL is the reference, not
// the URL a redirect ended at, so the base stays on the host the operator
// named. Absolute urls are returned unchanged;
// checkRemoteBaseURL then decides whether the result may be used.
func resolveSpecServerURL(specURL, serverURL string) string {
	if serverURL == "" {
		serverURL = "/"
	}
	su, err := url.Parse(specURL)
	if err != nil {
		return serverURL
	}
	ref, err := url.Parse(serverURL)
	if err != nil || ref.IsAbs() {
		return serverURL
	}
	// A base URL carries no query or fragment; dropping them also keeps a
	// token in the spec URL's query out of the stored url and its errors.
	out := su.ResolveReference(ref)
	out.RawQuery, out.Fragment, out.RawFragment, out.ForceQuery = "", "", "", false
	return out.String()
}

// isAbsoluteURL reports whether s parses as a URL with a scheme.
func isAbsoluteURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.IsAbs()
}

// stripDefaultPort removes u's port when it is the default for its scheme.
func stripDefaultPort(u *url.URL) {
	port := u.Port()
	if (port == "443" && strings.EqualFold(u.Scheme, "https")) || (port == "80" && strings.EqualFold(u.Scheme, "http")) {
		h := u.Hostname()
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		u.Host = h
	}
}

// hostPort returns u's host with the scheme's default port removed, so
// https://h and https://h:443 compare equal.
func hostPort(u *url.URL) string {
	port := u.Port()
	if (port == "443" && strings.EqualFold(u.Scheme, "https")) || (port == "80" && strings.EqualFold(u.Scheme, "http")) {
		port = ""
	}
	if port == "" {
		return u.Hostname()
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// checkRemoteBaseURL guards the base URL taken from a fetched spec. Tool
// calls (with injected credentials) go to that URL, so whoever can alter
// the spec must not be able to redirect them: the base must stay on the
// spec's host, never drop from https to http, and a plain-http spec may
// not choose the destination for credentialed calls at all.
func checkRemoteBaseURL(specURL string, base *url.URL, credentials bool) error {
	su, err := url.Parse(specURL)
	if err != nil {
		return err
	}
	if !strings.EqualFold(hostPort(su), hostPort(base)) {
		return fmt.Errorf("the fetched spec's base URL %q is on another host than the spec", base.Redacted())
	}
	if strings.EqualFold(su.Scheme, "https") && base.Scheme != "https" {
		return fmt.Errorf("the fetched spec's base URL %q downgrades https to http", base.Redacted())
	}
	if credentials && !strings.EqualFold(su.Scheme, "https") {
		return errors.New("headers are injected but the base URL would come from a spec fetched over plain http")
	}
	return nil
}

// reservedHeaders may not be injected: the reverse proxy manages framing,
// routing, and connection headers itself, and overriding them would corrupt
// or misroute the forwarded request.
var reservedHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true,
	"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true,
	"Upgrade": true, "Proxy-Connection": true,
	"Proxy-Authorization": true, "Proxy-Authenticate": true,
}

// validateHeaders checks injected header names are valid HTTP tokens, not
// reserved, and unique case-insensitively, and that values (already
// secret-expanded) contain no CR, LF, or NUL that could split the request.
func validateHeaders(h map[string]string, where string) error {
	seen := make(map[string]bool, len(h))
	for name, value := range h {
		if !isToken(name) {
			return fmt.Errorf("%s: invalid header name %q", where, name)
		}
		canon := http.CanonicalHeaderKey(name)
		if reservedHeaders[canon] {
			return fmt.Errorf("%s: header %q is managed by the proxy and cannot be injected", where, name)
		}
		if seen[canon] {
			return fmt.Errorf("%s: duplicate header %q (names are case-insensitive)", where, canon)
		}
		seen[canon] = true
		if strings.ContainsAny(value, "\r\n\x00") {
			// Deliberately does not echo the value: it may be a secret.
			return fmt.Errorf("%s: value of %q contains a CR, LF, or NUL character", where, name)
		}
	}
	return nil
}

// isToken reports whether s is a valid HTTP header field name (RFC 9110 token).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// validatePolicy checks a policy's tool_rules: every argument rule must carry
// at least one constraint (which also catches misspelled constraint keys,
// since those leave the rule empty) and regexes must compile.
func validatePolicy(p *Policy, where string) error {
	if p == nil {
		return nil
	}
	for tool, tr := range p.ToolRules {
		for arg, ar := range tr.Args {
			if ar.Equals == nil && len(ar.OneOf) == 0 && ar.Prefix == "" && ar.Suffix == "" && ar.Regex == "" && !ar.Required {
				return fmt.Errorf("%s: tool_rules.%s.args.%s: at least one constraint (equals, one_of, prefix, suffix, regex, required) is required", where, tool, arg)
			}
			if ar.Regex != "" {
				if _, err := regexp.Compile(ar.Regex); err != nil {
					return fmt.Errorf("%s: tool_rules.%s.args.%s: invalid regex: %w", where, tool, arg, err)
				}
			}
		}
	}
	return nil
}

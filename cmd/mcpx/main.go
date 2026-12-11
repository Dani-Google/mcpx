// mcpx - Lightweight MCP gateway proxy
//
// Sits between MCP clients and MCP servers, adding auth, rate limiting,
// tool-level access control, audit logging, and Prometheus metrics.
//
// Usage:
//
//	mcpx -c mcpx.yaml
//	mcpx -c mcpx.yaml -watch          # hot-reload on file change
//	mcpx -c mcpx.yaml -watch-interval 5s
//	mcpx --version                    # or: mcpx version
//	mcpx scan                         # scan local MCP client configs for tool poisoning
//	mcpx help                         # list commands and flags
//
// Send SIGHUP to the running process to force a reload at any time.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/auth"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/clientip"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/cors"
	"github.com/rohitgollarahalli/mcpx/internal/health"
	"github.com/rohitgollarahalli/mcpx/internal/hostcheck"
	"github.com/rohitgollarahalli/mcpx/internal/httperr"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/middleware"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/proxy"
	"github.com/rohitgollarahalli/mcpx/internal/ratelimit"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
	"github.com/rohitgollarahalli/mcpx/internal/tracing"
)

// Set at build time by GoReleaser (-ldflags "-X main.version=...").
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	// CLI flags
	configPath := flag.String("c", "mcpx.yaml", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.BoolVar(showVersion, "v", false, "print version and exit (shorthand)")
	watchFlag := flag.Bool("watch", false, "watch config file and hot-reload on change")
	watchInterval := flag.Duration("watch-interval", 2*time.Second, "config file poll interval when -watch is set")
	flag.Usage = func() { writeUsage(os.Stderr) }

	// Subcommands (scan, help, version). The gateway itself keeps its
	// flag-only interface; an unknown bare word is an error, not a gateway start.
	if handled, code := dispatchCommand(os.Args[1:], os.Stdout, os.Stderr, writeUsage); handled {
		os.Exit(code)
	}
	flag.Parse()
	if rejectExtraArgs(flag.Args(), os.Stderr, writeUsage) {
		os.Exit(cliExitUsage)
	}

	if *showVersion {
		fmt.Println(versionString())
		os.Exit(0)
	}

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("failed to load config", "path", *configPath, "error", err)
		os.Exit(1)
	}

	// Tracing is configured once at startup (the exporter connection persists
	// across reloads). On error we log and continue without tracing rather than
	// fail the gateway over telemetry; Init returns a no-op shutdown in that case.
	traceShutdown, err := tracing.Init(cfg.Tracing, version)
	if err != nil {
		slog.Error("failed to initialize tracing, continuing without it", "error", err)
	}
	initialTracing := cfg.Tracing != nil && cfg.Tracing.Enabled

	// Metrics collector persists across reloads so counters are not reset.
	mc := newCollector()

	// Tool-schema pin store persists across reloads so the integrity baseline
	// (and thus rug-pull detection) survives config changes. The mode is read
	// once at startup.
	integMode := integrity.ModeOff
	if cfg.Inspection != nil {
		integMode = integrity.ParseMode(cfg.Inspection.ToolIntegrity)
	}
	ts := integrity.NewStore(integMode)

	// Circuit-breaker state also persists across reloads (an open breaker
	// must not reset on SIGHUP); its settings are read once at startup.
	var bm *breaker.Manager
	if cb := cfg.CircuitBreaker; cb != nil && cb.Enabled {
		bm = breaker.NewManager(breaker.Config{
			FailureThreshold: cb.FailureThreshold,
			Cooldown:         time.Duration(cb.Cooldown),
			HalfOpenMax:      cb.HalfOpenMax,
		}, true)
	}

	// The response cache persists across reloads too, so a reload does not
	// throw away a warm cache. Its sizing is read once at startup; which tools
	// are cacheable comes from the per-server config and does reload. Set
	// cache.purge_on_reload to empty it on every reload instead.
	var cs *cache.Store
	if cc := cfg.Cache; cc != nil && cc.Enabled {
		cs = cache.New(cache.Config{
			MaxEntries:   cc.MaxEntries,
			DefaultTTL:   time.Duration(cc.DefaultTTL),
			MaxBodyBytes: cc.MaxBodyBytes,
		}, true)
	}

	// Stdio child processes also persist across reloads: a SIGHUP that
	// leaves a server's spawn config untouched keeps its process (and the
	// MCP sessions on it) running.
	sm := stdio.NewManager()

	// Build the initial handler and wrap it in a reloadable shell.
	// On reload, we atomically swap the inner handler — new requests see
	// the new config, in-flight requests finish against the old one.
	initialHandler, initialAudit := buildHandler(cfg, mc, ts, bm, sm, cs)
	reloadable := newReloadableHandler(initialHandler)

	// rl owns the reload state: the swappable handler, the live audit logger
	// (closed when retired, guarded by its own mutex because reload runs on
	// the SIGHUP and watch goroutines while the final Close runs on main) and
	// the guards for stale loads. The listen address is captured from the
	// initial config; changing it requires a restart.
	rl := &reloader{
		handler:        reloadable,
		mc:             mc,
		ts:             ts,
		bm:             bm,
		sm:             sm,
		cs:             cs,
		currentAudit:   initialAudit,
		initialListen:  cfg.Listen,
		initialTracing: initialTracing,
		lastApplied:    cfg.LoadStarted(),
		authWasOn:      authOn(cfg),
	}

	// Build HTTP server against the reloadable wrapper.
	// Every request's context comes from requestsCtx, so a shutdown can end
	// the requests that are still open (see shutdownServer).
	requestsCtx, cancelRequests := context.WithCancel(context.Background())
	defer cancelRequests()
	srv := &http.Server{
		Addr:         cfg.Listen,
		Handler:      reloadable,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
		BaseContext:  func(net.Listener) context.Context { return requestsCtx },
	}

	// Signals: SIGINT/SIGTERM = shutdown, SIGHUP = reload.
	shutdownCh := make(chan os.Signal, 1)
	signal.Notify(shutdownCh, os.Interrupt, syscall.SIGTERM)

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)

	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()

	// SIGHUP handler — always on, no flag needed.
	go func() {
		for range hupCh {
			slog.Info("SIGHUP received, reloading config", "path", *configPath)
			if err := rl.loadAndApply(*configPath); err != nil {
				slog.Error("reload failed, keeping previous config", "error", err)
			}
		}
	}()

	// Optional file-watch reload (opt-in via -watch).
	if *watchFlag {
		go config.Watch(watchCtx, *configPath, *watchInterval,
			rl.apply,
			func(err error) {
				slog.Error("config watch reload failed, keeping previous config", "error", err)
			},
		)
	}

	if w := rebindingWarning(cfg); w != "" {
		slog.Warn(w, "listen", cfg.Listen)
	}
	if w := authIgnoredWarning(cfg); w != "" {
		slog.Warn(w)
	}

	go func() {
		slog.Info("mcpx gateway starting",
			"version", version,
			"listen", cfg.Listen,
			"servers", len(cfg.Servers),
			"auth", authOn(cfg),
			"rate_limit", cfg.RateLimit != nil && cfg.RateLimit.Enabled,
			"audit", cfg.Audit != nil && cfg.Audit.Enabled,
			"watch", *watchFlag,
		)

		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	<-shutdownCh
	slog.Info("shutting down gracefully...")
	stopWatch()

	ctx, cancel := context.WithTimeout(context.Background(), shutdownLimit)
	defer cancel()

	if err := shutdownServer(ctx, srv, cancelRequests, shutdownGrace); err != nil {
		slog.Error("shutdown error", "error", err)
	}

	sm.CloseAll()

	// Flush any buffered spans before exit (no-op when tracing is disabled).
	if err := traceShutdown(ctx); err != nil {
		slog.Warn("failed to flush traces", "error", err)
	}

	rl.closeAudit()

	slog.Info("mcpx stopped")
}

const (
	// shutdownLimit is how long the HTTP server gets to shut down gracefully.
	// Closing stdio servers, flushing traces and closing the audit log come
	// after it and can add a few seconds.
	shutdownLimit = 10 * time.Second
	// shutdownGrace is how long open requests get to finish by themselves
	// once a shutdown has begun. It is close to the limit on purpose: a
	// request that would have finished inside the limit still gets its
	// answer, and the last second is for answering the ones that are ended.
	shutdownGrace = 9 * time.Second
)

// shutdownServer stops srv gracefully: it stops accepting connections and
// waits for the open requests to finish, until ctx is done. A request can
// take longer than that by design: a call waits up to request_timeout (30s
// by default) for its backend, and an event stream has no end. So after
// grace, cancelRequests cancels the context of every request that is still
// open. A call that is waiting for a backend then fails with a 502 and a
// stream is closed, which lets the server finish inside its limit instead of
// running into it and dropping those connections without an answer (#182).
func shutdownServer(ctx context.Context, srv *http.Server, cancelRequests context.CancelFunc, grace time.Duration) error {
	t := time.AfterFunc(grace, cancelRequests)
	defer t.Stop()
	return srv.Shutdown(ctx)
}

// stdioNotServed is the /health probe of a stdio server when the gateway
// could not be built: /mcp/ answers 503 then, and no client exists to ask.
func stdioNotServed(context.Context) error {
	return errors.New("gateway misconfigured: this server is not being served")
}

// buildGateway builds the MCP gateway of cfg, which writes its audit entries
// to al. On an error the shared stdio children are left alone, and al is still
// open: it stays the caller's to use or Close.
//
// Policy enforcement and audit logging live inside the gateway: they need the
// parsed MCP message (server, method, tool), which the proxy already extracts
// when routing. The remaining concerns (auth, rate limiting, metrics, CORS)
// are HTTP-level and wrap the gateway in assembleHandler.
func buildGateway(cfg *config.Config, al *audit.Logger, mc *metrics.Collector, ts *integrity.Store, bm *breaker.Manager, sm *stdio.Manager, cs *cache.Store) (*proxy.Gateway, error) {
	return proxy.New(cfg, policy.New(cfg.Servers, cfg.Clients), al, ts, bm, sm, mc, cs)
}

// openAudit opens the audit logger of cfg: a disabled one when cfg doesn't
// turn auditing on, an error when its log can't be opened.
func openAudit(cfg *config.Config) (*audit.Logger, error) {
	if cfg.Audit == nil {
		return audit.New(config.AuditConfig{})
	}
	return audit.New(*cfg.Audit)
}

// buildHandler builds the handler the process starts with. There is no earlier
// config to fall back on, so it always returns one: when the audit log can't
// be opened the gateway runs without it, and when the gateway can't be built
// /mcp/ answers 503 until a good reload. A reload keeps the running config
// instead in both cases (see reloader.apply).
//
// The returned audit logger is owned by the caller, which must Close it
// when the handler is retired (reload swap or shutdown).
func buildHandler(cfg *config.Config, mc *metrics.Collector, ts *integrity.Store, bm *breaker.Manager, sm *stdio.Manager, cs *cache.Store) (http.Handler, *audit.Logger) {
	al, err := openAudit(cfg)
	if err != nil {
		slog.Error("failed to initialize audit logger, continuing without audit", "error", err)
		al, _ = audit.New(config.AuditConfig{})
	}
	gw, err := buildGateway(cfg, al, mc, ts, bm, sm, cs)
	if err != nil {
		slog.Error("failed to build gateway, serving 503 on /mcp/", "error", err)
	}
	return assembleHandler(cfg, gw, al, mc), al
}

// assembleHandler constructs the full mux (MCP routes + health + metrics +
// servers listing) around gw, wrapped in the middleware chain derived from
// cfg. gw is nil when the gateway could not be built.
//
// The metrics collector is passed in so that counters survive reloads.
func assembleHandler(cfg *config.Config, gw *proxy.Gateway, al *audit.Logger, mc *metrics.Collector) http.Handler {
	mc.SetServersRegistered(int64(len(cfg.Servers)))

	// Build the health checker after the gateway: a stdio server is probed
	// through the gateway's own client.
	healthServers := make([]health.ServerInfo, 0, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		hs := health.ServerInfo{
			Name: srv.Name,
			URL:  srv.URL,
		}
		if srv.Transport == "stdio" {
			// No URL to poke; the child process reports its own state.
			hs.URL = "stdio:" + srv.Command
			// Ask the client the gateway routes to. The gateway is the only
			// caller of the manager's Ensure: a second call here, with a
			// config of its own, would replace the gateway's client on every
			// build (#180).
			hs.Probe = stdioNotServed
			if gw != nil {
				if probe := gw.StdioProbe(srv.Name); probe != nil {
					hs.Probe = probe
				}
			}
		} else if srv.Transport == "openapi" {
			// Probe the REST API itself, with its credentials and TLS
			// settings; a build error here also failed proxy.New above.
			if api, err := proxy.NewOpenAPIServer(srv); err == nil {
				hs.Probe = api.Probe
			}
		} else if t, err := proxy.BackendTransport(srv); err == nil && t != nil {
			// Probe with the backend's own TLS settings; a TLS error here
			// also failed proxy.New above, which reported it.
			hs.Transport = t
		}
		if srv.Policy != nil {
			hs.Policy = &health.PolicySummary{
				ReadOnly:   srv.Policy.ReadOnly,
				AllowTools: srv.Policy.AllowTools,
				DenyTools:  srv.Policy.DenyTools,
			}
		}
		healthServers = append(healthServers, hs)
	}
	checker := health.NewChecker(healthServers, version)

	// Assemble middleware chain (outermost first): CORS -> Metrics -> Auth -> Global rate limit -> Body limit -> Per-tool rate limit -> Gateway.
	var handler http.Handler
	if gw != nil {
		handler = gw
	} else {
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			httperr.Write(w, http.StatusServiceUnavailable, httperr.CodeMisconfigured, "gateway misconfigured")
		})
	}

	// Rate limiting is split around the body cap: the global limit runs first
	// and never reads the body, so a throttled request costs no body read (and
	// an oversized one still costs a token); the per-tool limit needs the
	// parsed body, so it runs after the cap. gw is nil when the gateway failed
	// to build, and then no body is read at all.
	var rl *ratelimit.Limiter
	if cfg.RateLimit != nil && cfg.RateLimit.Enabled {
		rl = ratelimit.New(*cfg.RateLimit)
		handler = rl.PerTool()(handler)
	}
	if gw != nil {
		handler = gw.LimitRequestBody(handler)
	}
	if rl != nil {
		handler = rl.Global()(handler)
	}

	// Built once so the OAuth validator (and its JWKS cache) is shared by
	// /mcp/ and, when ops.require_auth is on, the operational endpoints.
	authMW := func(h http.Handler) http.Handler { return h }
	if cfg.Auth != nil && cfg.Auth.Enabled {
		authMW = auth.Middleware(*cfg.Auth)
		handler = authMW(handler)
	}

	// Tracing wraps just outside auth so the root span covers auth, rate
	// limiting, and the gateway. No-op when tracing is disabled.
	if cfg.Tracing != nil && cfg.Tracing.Enabled {
		handler = tracing.Middleware(handler)
	}

	configured := make(map[string]bool, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		configured[srv.Name] = true
	}
	handler = metricsMiddleware(mc, configured, handler)

	// A refused request never reaches the metrics middleware above, so it is
	// counted here, and audit-logged because it never reaches the gateway.
	//
	// Refusals happen before auth, so the metric labels must not be
	// client-chosen: the server label is a configured name (else "unknown")
	// and the method a standard one (else "OTHER"), or an unauthenticated
	// client could create unbounded series.
	// Validate already accepted trusted_proxies (proxy.New also checks them);
	// nil means direct peer only.
	clients, err := clientip.New(cfg.TrustedProxies)
	if err != nil {
		slog.Error("invalid trusted_proxies", "error", err)
	}
	refused := func(r *http.Request, reason string) {
		server := metricServer(configured, r.URL.Path)
		method := metricMethod(r, false)
		mc.RecordRequest(server, method, http.StatusForbidden, 0)
		al.Log(audit.Entry{
			Timestamp:  time.Now().UTC(),
			Server:     server,
			Method:     r.Method,
			ClientIP:   clients.IP(r),
			Allowed:    false,
			Reason:     reason,
			StatusCode: http.StatusForbidden,
		})
	}

	// An Origin that is not on an explicit allowed_origins list is refused
	// with 403 (MCP Streamable HTTP: servers MUST validate Origin).
	rejectOrigin := func(r *http.Request, origin string) {
		refused(r, originRejectReason(origin))
	}
	// Operational endpoints get Origin validation without CORS headers.
	// MCP and OAuth metadata endpoints get full CORS handling.
	statusRoute := func(h http.Handler) http.Handler { return h }
	corsCfg := cors.DefaultConfig()
	if cfg.CORS != nil && cfg.CORS.Enabled {
		corsCfg = cors.Config{
			AllowedOrigins: cfg.CORS.AllowedOrigins,
			AllowedMethods: cfg.CORS.AllowedMethods,
			AllowedHeaders: cfg.CORS.AllowedHeaders,
			MaxAge:         cfg.CORS.MaxAge,
			OnReject:       rejectOrigin,
		}
		statusRoute = func(h http.Handler) http.Handler { return cors.OriginGuard(corsCfg, h) }
	}
	corsRoute := func(h http.Handler) http.Handler {
		return cors.Middleware(corsCfg, h)
	}
	handler = corsRoute(handler)

	// ops.require_auth puts /health, /servers and /metrics behind the same
	// auth as /mcp/. Validate guarantees auth is enabled then. The Origin
	// check stays outermost, and the protected-resource metadata route below
	// is never wrapped: clients read it before they have a token.
	opsRoute := func(h http.Handler) http.Handler { return statusRoute(h) }
	if cfg.Ops != nil && cfg.Ops.RequireAuth {
		opsRoute = func(h http.Handler) http.Handler {
			// Failed logins here count in mcpx_auth_failures_total, like
			// failures on /mcp/, so guessing against /metrics shows up.
			counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
				authMW(h).ServeHTTP(rw, r)
				if rw.statusCode == http.StatusUnauthorized {
					mc.RecordAuthFailure()
				}
			})
			return statusRoute(counted)
		}
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp/", handler)
	mux.Handle("/health", opsRoute(checker.Handler()))
	mux.Handle("/servers", opsRoute(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serversHandler(w, r, cfg)
	})))
	mux.Handle("/metrics", opsRoute(mc.Handler()))

	// When acting as an OAuth 2.1 resource server, publish RFC 9728 Protected
	// Resource Metadata so clients can discover the authorization server.
	if cfg.Auth != nil && cfg.Auth.Enabled && cfg.Auth.Type == "oauth" && cfg.Auth.OAuth != nil {
		mux.Handle(auth.MetadataPath, corsRoute(auth.ProtectedResourceMetadataHandler(*cfg.Auth.OAuth)))
	}

	// The Host check wraps every route, whether or not the request has an
	// Origin: after a DNS rebind the browser may omit Origin, but Host is
	// always the attacker's domain.
	guarded := hostcheck.Middleware(hostMatcher(cfg), func(r *http.Request, host string) {
		refused(r, hostRejectReason(host))
	}, mux)

	return middleware.RequestID(guarded)
}

// originRejectReason is the audit reason for a request refused because of its
// Origin header. The value is client-controlled, so it is length-capped.
func originRejectReason(origin string) string {
	const maxLen = 200
	if origin == "" {
		return httperr.CodeOriginNotAllowed + ": empty or repeated Origin header"
	}
	if len(origin) > maxLen {
		origin = origin[:maxLen] + "..."
	}
	return fmt.Sprintf("%s: Origin %q is not in cors.allowed_origins", httperr.CodeOriginNotAllowed, origin)
}

// hostMatcher builds the Host allow list: allowed_hosts when set, else the
// loopback names when the gateway listens on loopback, else no check.
func hostMatcher(cfg *config.Config) *hostcheck.Matcher {
	list := cfg.AllowedHosts
	if len(list) == 0 {
		list = hostcheck.DefaultsFor(cfg.Listen)
	}
	m, err := hostcheck.New(list)
	if err != nil {
		// Validate already accepted allowed_hosts and the defaults are fixed,
		// so this is unreachable; fall back to localhost only, not allow-all.
		slog.Error("invalid allowed_hosts", "error", err)
		m, _ = hostcheck.New([]string{"localhost"})
	}
	return m
}

// hostRejectReason is the audit reason for a request refused because of its
// Host header. The value is client-controlled, so it is length-capped.
func hostRejectReason(host string) string {
	const maxLen = 200
	if len(host) > maxLen {
		host = host[:maxLen] + "..."
	}
	return fmt.Sprintf("%s: Host %q is not in allowed_hosts", httperr.CodeHostNotAllowed, host)
}

// authOn reports whether requests to /mcp/ must carry a credential: auth is
// enabled with a type other than "none". An enabled block with type "none"
// checks nothing, so it counts as off in the startup log and in
// rebindingWarning.
func authOn(cfg *config.Config) bool {
	return cfg.Auth != nil && cfg.Auth.Enabled && cfg.Auth.Type != "none"
}

// authIgnoredWarning returns a warning when the auth block carries settings
// that are not used because auth is off: enabled is not true, or type is
// "none". The settings are token, clients, header, an oauth section, and a
// type other than "none" on a disabled block. The gateway then takes
// requests without credentials, which may not be what the operator meant.
// It is a warning and not an error so that a config which parks a disabled
// block keeps loading. A block with only type "none" asks for no auth and
// sets nothing else, so it gets no warning. The warning names the keys that
// are set, never their values.
func authIgnoredWarning(cfg *config.Config) string {
	a := cfg.Auth
	if a == nil || authOn(cfg) {
		return ""
	}
	none := a.Type == "none"
	var set []string
	if a.Type != "" && !none {
		set = append(set, "type")
	}
	if a.Token != "" {
		set = append(set, "token")
	}
	if len(a.Clients) > 0 {
		set = append(set, "clients")
	}
	if a.Header != "" {
		set = append(set, "header")
	}
	if a.OAuth != nil {
		set = append(set, "oauth")
	}
	if len(set) == 0 {
		return ""
	}
	var why, fix string
	switch {
	case !a.Enabled && none:
		why = `auth.enabled is not true and auth.type is "none"`
		fix = "set auth.enabled: true and auth.type to bearer, api_key or oauth"
	case none:
		why = `auth.type is "none"`
		fix = "set auth.type to bearer, api_key or oauth"
	default:
		why = "auth.enabled is not true"
		fix = "set auth.enabled: true"
	}
	return "auth block sets " + strings.Join(set, ", ") + " but " + why +
		", so it is ignored and requests need no credentials. To turn auth on, " + fix +
		"; otherwise remove the unused keys"
}

// rebindingWarning returns a warning when a web page can reach an
// unauthenticated gateway through DNS rebinding: auth is off, the Host check
// is not active, and the gateway listens on loopback (allowed_hosts has "*")
// or on all interfaces. It returns "" when there is nothing to warn about.
func rebindingWarning(cfg *config.Config) string {
	if authOn(cfg) {
		return ""
	}
	if hostMatcher(cfg).Active() {
		return ""
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if host != "" && !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback() && !ip.IsUnspecified()) {
		return ""
	}
	return "gateway has auth off and no Host check, so a web page can reach it through DNS rebinding. Set allowed_hosts to the names clients use (or enable auth)"
}

// reloadableHandler is an http.Handler that forwards every request to
// an atomically-swappable inner handler. New requests see the new
// handler the instant swap() returns; in-flight requests finish against
// whichever handler they started with.
type reloadableHandler struct {
	current atomic.Pointer[http.Handler]
}

func newReloadableHandler(h http.Handler) *reloadableHandler {
	r := &reloadableHandler{}
	r.current.Store(&h)
	return r
}

func (r *reloadableHandler) swap(h http.Handler) {
	r.current.Store(&h)
}

func (r *reloadableHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h := *r.current.Load()
	h.ServeHTTP(w, req)
}

// metricsMiddleware wraps a handler to track request count, latency, and active connections.
func metricsMiddleware(mc *metrics.Collector, configured map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mc.IncrActiveConnections()
		defer mc.DecrActiveConnections()

		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(rw, r)

		server := metricServer(configured, r.URL.Path)
		method := metricMethod(r, true)

		mc.RecordRequest(server, method, rw.statusCode, time.Since(start))

		// Auth and rate-limit middleware are the only sources of these status
		// codes in the chain, so the response status tells us which fired.
		switch rw.statusCode {
		case http.StatusUnauthorized:
			mc.RecordAuthFailure()
		case http.StatusTooManyRequests:
			mc.RecordRateLimitHit()
		}
	})
}

// responseWriter captures the status code for metrics. It stays
// streaming-transparent: Flush delegates so SSE events reach the client
// immediately, and Unwrap lets http.ResponseController (used by the
// gateway to lift write deadlines for streams) reach the real writer.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (rw *responseWriter) Unwrap() http.ResponseWriter { return rw.ResponseWriter }

// metricServer returns the server metric label: a configured server name,
// else "unknown". The path is client-chosen, so it never becomes a label as is.
func metricServer(configured map[string]bool, path string) string {
	if strings.HasPrefix(path, "/mcp/") {
		if name := extractServerName(path); configured[name] {
			return name
		}
	}
	return "unknown"
}

// metricMethod returns the method metric label: a known MCP method from the
// X-MCP-Method header (only when useHeader is set), else a standard HTTP
// method, else "OTHER". Both sources are client-chosen.
func metricMethod(r *http.Request, useHeader bool) string {
	if useHeader {
		if m := r.Header.Get("X-MCP-Method"); mcp.KnownMethod(m) {
			return m
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodHead, http.MethodOptions, http.MethodPatch:
		return r.Method
	}
	return "OTHER"
}

// extractServerName extracts the server name from /mcp/{server}/...
func extractServerName(path string) string {
	if len(path) < 5 {
		return "unknown"
	}
	rest := path[5:] // strip "/mcp/"
	for i, c := range rest {
		if c == '/' {
			return rest[:i]
		}
	}
	return rest
}

// serversHandler returns the list of registered backend servers.
func serversHandler(w http.ResponseWriter, _ *http.Request, cfg *config.Config) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"servers":[`))
	for i, srv := range cfg.Servers {
		if i > 0 {
			w.Write([]byte(","))
		}
		url := srv.URL
		if srv.Transport == "stdio" {
			url = "stdio:" + srv.Command
		}
		fmt.Fprintf(w, `{"name":%q,"url":%q}`, srv.Name, url)
	}
	w.Write([]byte("]}"))
}

// newCollector builds the metrics collector and tells it the build version
// and commit, so mcpx_info on /metrics matches `mcpx version`.
func newCollector() *metrics.Collector {
	mc := metrics.New()
	mc.SetBuildInfo(version, commit)
	return mc
}

// versionString is the --version output: "mcpx v0.2.0 (commit abc1234, built
// 2026-11-22T00:00:00Z)" for release and go-install builds, "mcpx dev" when no
// version is known (see resolveVersion).
func versionString() string {
	if version == "dev" {
		return "mcpx dev"
	}
	return fmt.Sprintf("mcpx v%s (commit %s, built %s)", version, commit, date)
}

// reloader applies freshly loaded configs to the running gateway: it
// rebuilds the handler chain, atomically swaps it into handler and retires
// what the old config owned. The persistent pieces (metrics, integrity
// store, breakers, stdio children, cache) are shared across reloads.
type reloader struct {
	handler *reloadableHandler
	mc      *metrics.Collector
	ts      *integrity.Store
	bm      *breaker.Manager
	sm      *stdio.Manager
	cs      *cache.Store

	initialListen  string
	initialTracing bool

	// authWasOn is whether the config applied last required credentials
	// (authOn). Guarded by mu. A reload that turns it off is logged at
	// WARN so the change is visible.
	authWasOn bool

	// mu serializes reloads. SIGHUP and -watch reloads can overlap, and a
	// load may be slow (spec URLs are fetched), so a config whose load
	// started before the last applied one is dropped as stale.
	mu          sync.Mutex
	lastApplied time.Time

	// currentAudit is the live audit logger, closed when retired. Guarded
	// by auditMu: reload runs on the SIGHUP and watch goroutines, the final
	// Close on the main goroutine.
	auditMu      sync.Mutex
	currentAudit *audit.Logger
}

// loadAndApply loads the config at path and applies it. A config that fails
// to load is not applied: the previous handler keeps serving.
func (r *reloader) loadAndApply(path string) error {
	newCfg, err := config.Load(path)
	if err != nil {
		return err
	}
	return r.apply(newCfg)
}

// apply applies a freshly loaded config by rebuilding the handler chain and
// atomically swapping it. When the audit log can't be opened or the gateway
// can't be built (a ca_file that was deleted after the config loaded, say) it
// returns the error and the running config keeps serving, like for a config
// that fails to load: everything that changes shared state comes after both.
func (r *reloader) apply(newCfg *config.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if newCfg.LoadStarted().Before(r.lastApplied) {
		slog.Warn("dropping stale config reload; a newer load was already applied")
		return nil
	}
	newAudit, err := openAudit(newCfg)
	if err != nil {
		return err
	}
	gw, err := buildGateway(newCfg, newAudit, r.mc, r.ts, r.bm, r.sm, r.cs)
	if err != nil {
		_ = newAudit.Close() // a new audit file may be left behind, empty
		return fmt.Errorf("building gateway: %w", err)
	}
	r.lastApplied = newCfg.LoadStarted()
	authNow := authOn(newCfg)
	if r.authWasOn && !authNow {
		slog.Warn("config reload turned auth off; requests no longer need credentials")
	}
	r.authWasOn = authNow
	if newCfg.Listen != r.initialListen {
		slog.Warn("listen address change requires restart; ignoring",
			"current", r.initialListen, "new", newCfg.Listen)
	}
	if newTracing := newCfg.Tracing != nil && newCfg.Tracing.Enabled; newTracing != r.initialTracing {
		slog.Warn("tracing enable/disable requires restart; ignoring",
			"current", r.initialTracing, "new", newTracing)
	}
	if newCache := newCfg.Cache != nil && newCfg.Cache.Enabled; newCache != r.cs.Enabled() {
		slog.Warn("cache enable/disable requires restart; ignoring",
			"current", r.cs.Enabled(), "new", newCache)
	}
	if newCfg.Listen != r.initialListen {
		// The listen address is not applied, so the loopback defaults
		// of the Host check must follow the address in use.
		newCfg.Listen = r.initialListen
	}
	if w := rebindingWarning(newCfg); w != "" {
		slog.Warn(w, "listen", newCfg.Listen)
	}
	if w := authIgnoredWarning(newCfg); w != "" {
		slog.Warn(w)
	}
	if newCfg.Cache != nil && newCfg.Cache.PurgeOnReload {
		// Empty the cache and start a new generation for the new gateway,
		// before it serves. Requests still running on the old one keep the
		// old generation: a reply they get from now on is not stored, and
		// requests on the new gateway never wait on theirs to share it, so
		// nothing produced under the old config is served from the cache
		// after the reload (#245).
		gw.UseCacheGeneration(r.cs.Purge())
	}
	r.handler.swap(assembleHandler(newCfg, gw, newAudit, r.mc))
	// Stop child processes for stdio servers dropped from the config.
	active := make(map[string]bool)
	for _, s := range newCfg.Servers {
		if s.Transport == "stdio" {
			active[s.Name] = true
		}
	}
	r.sm.Prune(active)
	// Close the retired audit logger's file handle. In-flight requests
	// on the old handler may lose their audit lines — acceptable, and
	// strictly better than leaking a handle on every reload.
	r.auditMu.Lock()
	if r.currentAudit != nil {
		if err := r.currentAudit.Close(); err != nil {
			slog.Warn("failed to close retired audit logger", "error", err)
		}
	}
	r.currentAudit = newAudit
	r.auditMu.Unlock()
	slog.Info("config reloaded",
		"servers", len(newCfg.Servers),
		"auth", authOn(newCfg),
		"rate_limit", newCfg.RateLimit != nil && newCfg.RateLimit.Enabled,
		"audit", newCfg.Audit != nil && newCfg.Audit.Enabled,
	)
	return nil
}

// closeAudit closes the live audit logger at shutdown.
func (r *reloader) closeAudit() {
	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	if r.currentAudit != nil {
		if err := r.currentAudit.Close(); err != nil {
			slog.Warn("failed to close audit logger", "error", err)
		}
	}
}

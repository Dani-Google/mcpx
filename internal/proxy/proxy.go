// Package proxy implements the core MCP reverse proxy.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/auth"
	"github.com/rohitgollarahalli/mcpx/internal/breaker"
	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/clientip"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/cors"
	"github.com/rohitgollarahalli/mcpx/internal/dlp"
	"github.com/rohitgollarahalli/mcpx/internal/httperr"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/openapi"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
	"github.com/rohitgollarahalli/mcpx/internal/tracing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type Gateway struct {
	servers  map[string]*Backend
	policy   *policy.Engine
	audit    *audit.Logger
	tools    *integrity.Store
	metrics  *metrics.Collector
	breakers *breaker.Manager // may be nil/disabled: Get returns nil breakers
	cache    *cache.Store     // may be nil/disabled: every method is a no-op
	cacheGen uint64           // cache generation replies are stored and shared in (see UseCacheGeneration)
	rules    cacheRules       // per-server, per-tool cache TTLs (empty when caching is off)
	filter   bool             // remove policy-denied tools from tools/list responses
	inspect  bool             // true when integrity or filtering needs response interception
	dlp      *dlpGate         // inspection.dlp; nil when off
	limits   config.Limits    // size caps on backend replies
	mux      *http.ServeMux
	clients  *clientip.Resolver // audit client_ip; nil = direct peer

	inspectTimeout time.Duration // read deadline for a tools/list reply under inspection

	results   string // inspection.tool_results: "", "warn" or "enforce"
	resultCap int64  // largest tools/call reply (or SSE event) scanned
}

type Backend struct {
	Name   string
	URL    string
	Proxy  *httputil.ReverseProxy // http/sse transports
	Stdio  *stdio.Client          // stdio transport
	Config config.ServerConfig
}

// replyFlushInterval is the reverse proxies' FlushInterval. It is a variable
// only so that a test can switch the flush timer off (SetReplyFlushInterval
// in export_test.go); it is read when a gateway is built.
var replyFlushInterval = 100 * time.Millisecond

// ctxKey is the private type for request-scoped values the gateway threads
// through the reverse proxy into ModifyResponse.
type ctxKey int

const ctxKeyReqInfo ctxKey = iota

// reqInfo carries the parsed MCP routing details from handleMCP into the
// ModifyResponse hook (which only receives the outbound *http.Response).
type reqInfo struct {
	server string
	method string
	client string
	id     json.RawMessage // JSON-RPC id exactly as sent, echoed in gateway-made errors
	cursor string          // tools/list request cursor, "" for the first page

	// dlp collects inspection.dlp findings in the reply, for the audit entry.
	dlp dlp.Findings

	// Set by modifyResponse when it blocks a tools/list reply, so handleMCP
	// writes the one audit entry for the request.
	blockReason string

	// reply applies request_timeout to an http or sse backend's reply, nil
	// for openapi (see replyWatch).
	reply *replyWatch

	// tool is the tools/call tool name. findings and resultNote are set by
	// tool result inspection for the audit entry: the rule ids found, and a
	// reason for a reply that was flagged or could not be inspected but was
	// forwarded (warn mode).
	tool       string
	findings   []string
	resultNote string
}

// New builds a gateway. The policy engine and audit logger enforce/record
// per-request decisions; the integrity store (may be nil) pins tool schemas;
// the breaker manager (may be nil) fails fast on repeatedly-failing backends;
// the stdio manager (required only when a stdio server is configured) owns
// local child processes; the response cache (may be nil) serves repeat calls
// to idempotent tools. Tool-list filtering is enabled via
// cfg.Inspection.FilterToolsList.
func New(cfg *config.Config, pe *policy.Engine, al *audit.Logger, ts *integrity.Store, bm *breaker.Manager, sm *stdio.Manager, mc *metrics.Collector, cs *cache.Store) (*Gateway, error) {
	g := &Gateway{
		servers:  make(map[string]*Backend),
		policy:   pe,
		audit:    al,
		tools:    ts,
		metrics:  mc,
		breakers: bm,
		cache:    cs,
		cacheGen: cs.Generation(),
		mux:      http.NewServeMux(),
	}
	cr, err := clientip.New(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	g.clients = cr
	g.inspectTimeout = defaultToolsListTimeout
	g.limits = cfg.EffectiveLimits()
	if cfg.Inspection != nil {
		g.filter = cfg.Inspection.FilterToolsList
		if d := time.Duration(cfg.Inspection.ToolsListTimeout); d > 0 {
			g.inspectTimeout = d
		}
		if m := cfg.Inspection.ToolResults; m == resultsWarn || m == resultsEnforce {
			g.results = m
		}
		g.resultCap = cfg.Inspection.EffectiveMaxResultScanBytes()
		if g.resultCap > g.limits.MaxResponseBytes {
			g.resultCap = g.limits.MaxResponseBytes
		}
	}
	if cfg.Inspection != nil {
		gate, err := newDLPGate(cfg.Inspection.DLP)
		if err != nil {
			return nil, err
		}
		g.dlp = gate
	}
	if cs.Enabled() {
		g.rules = buildCacheRules(cfg.Servers, cs.DefaultTTL())
	}
	g.inspect = g.filter || (ts != nil && ts.Enabled())
	if cfg.Limits != nil && cfg.Limits.MaxToolsPerServer > 0 && !g.inspect {
		slog.Warn("limits.max_tools_per_server is set but not enforced: it needs inspection.tool_integrity or inspection.filter_tools_list, because the gateway only parses tools/list replies then")
	}

	// The stdio manager is shared with the gateway that is serving now, and
	// Ensure stops a running child whose settings changed. So clients are
	// taken from it only once nothing below can fail any more: a gateway that
	// can't be built must not disturb the one it would have replaced (#205).
	// The map is by name because the last entry of a name wins, as it does in
	// policy.New: an earlier stdio entry must not replace a later one.
	stdioClients := make(map[string]func())
	for _, sc := range cfg.Servers {
		delete(stdioClients, sc.Name)
		switch sc.Transport {
		case "http", "sse", "openapi":
			var p *httputil.ReverseProxy
			inject := sc.Headers
			if sc.Transport == "openapi" {
				// The REST API is wrapped by an MCP server living inside the
				// gateway. Fronting it with the same reverse proxy as a remote
				// backend gives it the full pipeline (tools/list inspection,
				// caching, circuit breaker) with no special cases. Its headers
				// go to the upstream API, not to this in-process hop.
				srv, err := NewOpenAPIServer(sc)
				if err != nil {
					return nil, fmt.Errorf("server %q: %w", sc.Name, err)
				}
				p = httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "openapi.mcpx.internal"})
				p.Transport = openapi.HandlerTransport{Handler: srv}
				inject = nil
			} else {
				target, err := url.Parse(sc.URL)
				if err != nil {
					return nil, fmt.Errorf("parsing URL for server %q: %w", sc.Name, err)
				}
				p = httputil.NewSingleHostReverseProxy(target)
				transport, err := BackendTransport(sc)
				if err != nil {
					return nil, fmt.Errorf("server %q: tls: %w", sc.Name, err)
				}
				if transport != nil {
					p.Transport = transport
				}
			}
			// The stdlib flushes text/event-stream bodies immediately; the
			// interval keeps a reply of another type that arrives in parts
			// moving to the client. Such a reply is not a stream to the
			// gateway: it has to arrive whole within request_timeout (see
			// replyWatch). MCP's Streamable HTTP streams only as
			// text/event-stream.
			p.FlushInterval = replyFlushInterval
			serverName := sc.Name
			p.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
				nr := noReply(r.Context(), err)
				// A body that ran out of time was counted when it happened.
				if nr == nil || !nr.body {
					g.recordBackendFailure(serverName)
				}
				if nr != nil {
					writeNoReply(w, r, nr)
					return
				}
				httperr.Write(w, http.StatusBadGateway, httperr.CodeUpstreamError, "upstream error: "+err.Error())
			}
			// Wrap the director unconditionally so trace context is injected
			// into every outbound request (instrumented backends continue the
			// trace). When inspection is on we also force identity encoding so
			// ModifyResponse sees plain JSON and pin tools/list to a JSON
			// response: a Streamable HTTP backend may otherwise answer over
			// SSE, which would bypass integrity pinning and list filtering.
			// Injected headers (backend credentials) are set after the stock
			// director and replace any same-named client header, so a client
			// can neither see nor override them.
			// Director is deprecated since Go 1.26 in favour of Rewrite.
			// Rewrite also changes how X-Forwarded-* headers are handled, so
			// the switch gets its own change and review (#30).
			orig := p.Director                     //nolint:staticcheck // SA1019: migration to Rewrite tracked in #30
			p.Director = func(req *http.Request) { //nolint:staticcheck // SA1019: see above
				orig(req)
				dropClientHopHeaders(req.Header)
				for k, v := range inject {
					req.Header.Set(k, v)
				}
				tracing.InjectHeaders(req.Context(), req.Header)
				if !g.inspect && g.results == "" && !g.dlpResults() {
					// Let Go's transport negotiate gzip and decode it, so
					// the size limits count decoded bytes (limitResponse).
					req.Header.Del("Accept-Encoding")
				}
				if g.inspect || g.results != "" || g.dlpResults() {
					// Explicit identity: with the header unset, Go's transport
					// asks for gzip and decodes it with no size limit.
					req.Header.Set("Accept-Encoding", "identity")
				}
				if g.inspect {
					if info, _ := req.Context().Value(ctxKeyReqInfo).(*reqInfo); info != nil && info.method == mcp.MethodToolsList {
						req.Header.Set("Accept", "application/json")
					}
				}
			}
			// ModifyResponse feeds the circuit breaker (5xx = failure),
			// inspects tools/list and applies the size limits.
			p.ModifyResponse = g.modifyResponse
			g.servers[sc.Name] = &Backend{Name: sc.Name, URL: sc.URL, Proxy: p, Config: sc}
		case "stdio":
			if sm == nil {
				return nil, fmt.Errorf("server %q: stdio transport requires a stdio manager", sc.Name)
			}
			scfg := stdio.FromServerConfig(sc)
			scfg.MaxLineBytes, scfg.LimitName = int(g.limits.MaxResponseBytes), "limits.max_response_bytes"
			if g.limits.MaxToolsListBytes > g.limits.MaxResponseBytes {
				scfg.MaxLineBytes, scfg.LimitName = int(g.limits.MaxToolsListBytes), "limits.max_tools_list_bytes"
			}
			stdioClients[sc.Name] = func() {
				client := sm.Ensure(sc.Name, scfg)
				g.servers[sc.Name] = &Backend{Name: sc.Name, URL: "stdio:" + sc.Command, Stdio: client, Config: sc}
			}
		}
	}
	for _, add := range stdioClients {
		add()
	}
	g.mux.HandleFunc("/mcp/", g.handleMCP)
	g.mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "ok", "servers": len(g.servers)})
	})
	g.mux.HandleFunc("/servers", func(w http.ResponseWriter, r *http.Request) {
		type info struct {
			Name, URL, Transport string
			ReadOnly             bool
		}
		var s []info
		for _, b := range g.servers {
			readOnly := b.Config.Policy != nil && b.Config.Policy.ReadOnly
			s = append(s, info{b.Name, b.URL, b.Config.Transport, readOnly})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s)
	})
	return g, nil
}

// StdioProbe returns the health probe of the stdio client this gateway
// routes name to, or nil when name is not one of its stdio servers. /health
// must use it instead of asking the stdio manager for a client of its own:
// the manager keeps one client per name, the one from the last Ensure.
func (g *Gateway) StdioProbe(name string) func(context.Context) error {
	if b, ok := g.servers[name]; ok && b.Stdio != nil {
		return b.Stdio.Probe
	}
	return nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.mux.ServeHTTP(w, r) }

// recordToolCall records a tools/call policy decision. It is a no-op for
// non-tool requests (empty tool) and when no metrics collector is configured.
func (g *Gateway) recordToolCall(server, tool, decision, client string) {
	if g.metrics == nil || tool == "" {
		return
	}
	g.metrics.RecordToolCall(server, g.toolLabel(server, tool), decision, client)
}

// toolLabel is the metric label for a tool name. The name comes from the
// client, so with tool pinning on (warn or enforce) only names in the server's
// latest tools/list keep their own label and the rest share
// metrics.OverflowToolLabel. Without pinning the gateway has no list to check
// against and the collector's per-server cap applies.
func (g *Gateway) toolLabel(server, tool string) string {
	if g.tools != nil && g.tools.Enabled() && !g.tools.Listed(server, tool) {
		return metrics.OverflowToolLabel
	}
	return tool
}

// recordBackendFailure feeds a backend failure to its circuit breaker,
// logging and counting the transition when this failure trips it open.
func (g *Gateway) recordBackendFailure(server string) {
	br := g.breakers.Get(server)
	if br == nil {
		return
	}
	if br.RecordFailure() {
		slog.Warn("circuit breaker opened", "server", server)
		if g.metrics != nil {
			g.metrics.RecordBreakerTrip()
		}
	}
	g.setBreakerMetric(server, br)
}

// bodyFailed counts a reply whose body ran out of time or grew past a size
// limit as a backend failure, once per request: not again when the reply's
// 5xx status or an earlier body failure was already counted. For the probe
// of a half-open circuit, which was recorded as a success when its first
// byte arrived, it opens the circuit again directly; as one failure of a
// freshly closed circuit it would let failure_threshold more requests through
// to a backend that has just failed its probe.
func (g *Gateway) bodyFailed(info *reqInfo) {
	probe := false
	if w := info.reply; w != nil {
		if w.counted {
			return
		}
		w.counted = true
		probe = w.probe
	}
	br := g.breakers.Get(info.server)
	if br == nil || !probe {
		g.recordBackendFailure(info.server)
		return
	}
	if br.Trip() {
		slog.Warn("circuit breaker opened", "server", info.server)
		if g.metrics != nil {
			g.metrics.RecordBreakerTrip()
		}
	}
	g.setBreakerMetric(info.server, br)
}

func (g *Gateway) setBreakerMetric(server string, br *breaker.Breaker) {
	if g.metrics != nil {
		g.metrics.SetBreakerState(server, int64(br.State()))
	}
}

func (g *Gateway) handleMCP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	path := strings.TrimPrefix(r.URL.Path, "/mcp/")
	parts := strings.SplitN(path, "/", 2)
	sn := parts[0]
	b, ok := g.servers[sn]
	if !ok {
		httperr.Write(w, http.StatusNotFound, httperr.CodeUnknownServer, "unknown server: "+sn)
		return
	}
	// LimitRequestBody has normally read and bounded the body already (so the
	// rate limiter in front never sees an unbounded one); this keeps the
	// gateway safe when it is used without that middleware.
	body, tooBig, err := readRequestBody(w, r, g.limits.MaxRequestBytes)
	if tooBig {
		g.refuseTooLarge(w, r, sn, start)
		return
	}
	if err != nil {
		httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "failed to read request body")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	client := auth.ClientFrom(r.Context())
	entry := audit.Entry{Timestamp: time.Now().UTC(), Server: sn, Client: client, ClientIP: g.clients.IP(r)}
	// reject answers 400 with a JSON-RPC error and an audit entry.
	reject := func(method, reason string, code int) {
		entry.Method = method
		entry.Allowed = false
		entry.Reason = reason
		entry.StatusCode = http.StatusBadRequest
		entry.DurationMs = time.Since(start).Milliseconds()
		g.audit.Log(entry)
		writeRawRPCError(w, http.StatusBadRequest, safeRPCID(body), code, reason)
	}
	mreq, rej := screen(body, g.policy.Configured(sn, client) || g.dlp != nil || checksMCPHeaders(r.Header), g.inspect)
	if rej == nil {
		rej = screenHeaders(r.Header, body, mreq)
		if rej != nil && mreq != nil {
			if tc, _ := mcp.ParseToolCall(mreq); tc != nil {
				entry.Tool = tc.Name
			}
		}
	}
	if rej != nil {
		reject(rej.method, rej.reason, rej.rpcCode)
		return
	}
	var toolCall *mcp.ToolCallParams
	if mreq != nil {
		entry.Method = mreq.Method
		if tc, _ := mcp.ParseToolCall(mreq); tc != nil {
			toolCall = tc
			entry.Tool = tc.Name
		}
		tracing.Annotate(r.Context(), sn, entry.Method, entry.Tool, client)
		_, polSpan := tracing.Tracer().Start(r.Context(), "mcpx.policy")
		result := g.policy.Evaluate(sn, client, mreq)
		polSpan.End()
		if !result.Allowed {
			tracing.MarkDenied(r.Context(), result.Reason)
			entry.Allowed = false
			entry.Reason = result.Reason
			entry.StatusCode = http.StatusForbidden
			entry.DurationMs = time.Since(start).Milliseconds()
			g.audit.Log(entry)
			g.recordToolCall(sn, entry.Tool, "deny", client)
			httperr.WriteRPC(w, http.StatusForbidden, mreq.ID, -32600, result.Reason)
			return
		}
		if reason, denied := g.integrityDenial(sn, mreq, toolCall); denied {
			tracing.MarkDenied(r.Context(), reason)
			entry.Allowed = false
			entry.Reason = reason
			entry.StatusCode = http.StatusForbidden
			entry.DurationMs = time.Since(start).Milliseconds()
			g.audit.Log(entry)
			g.recordToolCall(sn, entry.Tool, "deny", client)
			httperr.WriteRPC(w, http.StatusForbidden, mreq.ID, -32600, reason)
			return
		}
		if reason, denied := g.dlpArguments(&entry, sn, mreq, toolCall); denied {
			tracing.MarkDenied(r.Context(), reason)
			entry.Allowed = false
			entry.Reason = reason
			entry.StatusCode = http.StatusForbidden
			entry.DurationMs = time.Since(start).Milliseconds()
			g.audit.Log(entry)
			g.recordToolCall(sn, entry.Tool, "deny", client)
			httperr.WriteRPC(w, http.StatusForbidden, mreq.ID, -32600, reason)
			return
		}
		g.recordToolCall(sn, entry.Tool, "allow", client)
	}
	// The request is admitted. Before anything waits (a cache follower waits
	// for its leader, the backend call waits for the reply), make sure the
	// reply can still be written when it comes.
	g.extendWriteDeadline(w, r, b, mreq)
	// Response cache. Consulted after policy (so a denied call is never
	// answered from a warm entry) but before the circuit breaker: a hit costs
	// the backend nothing, so it is worth serving even while the circuit is
	// open. A miss returns an op the backend call below fills in.
	hit, cop := g.beginCache(r.Context(), sn, client, mreq, toolCall)
	if hit != nil {
		g.dlpCacheHit(&entry, sn, hit, toolCall)
		entry.Allowed = true
		entry.Cache = "hit"
		entry.StatusCode = g.serveCacheHit(w, hit, body)
		entry.DurationMs = time.Since(start).Milliseconds()
		g.audit.Log(entry)
		return
	}
	if cop != nil {
		entry.Cache = "miss"
		if !cop.lead {
			// This request waited for another one's reply to the same call,
			// got none, and now calls the backend itself. Its time budget
			// starts here.
			g.restartWriteDeadline(w, r, b, mreq, start)
		}
		// Release whatever happens below: a follower blocked on this key
		// must never be stranded by an early return or panic. The paths that
		// produce a reply release earlier, before they write it to the
		// client; this is then a no-op.
		defer g.releaseFlight(cop, nil)
	}
	// Fail fast while the backend's circuit is open instead of queueing
	// requests against a dead upstream.
	if br := g.breakers.Get(sn); br != nil && !br.Allow() {
		entry.Allowed = false
		entry.Reason = "circuit breaker open"
		entry.StatusCode = http.StatusServiceUnavailable
		entry.DurationMs = time.Since(start).Milliseconds()
		g.audit.Log(entry)
		msg := fmt.Sprintf("server %q temporarily unavailable (circuit open)", sn)
		if mreq != nil {
			httperr.WriteRPC(w, http.StatusServiceUnavailable, mreq.ID, -32000, msg)
		} else {
			httperr.Write(w, http.StatusServiceUnavailable, httperr.CodeUpstreamUnavailable, msg)
		}
		return
	}
	// Stdio backends bypass the reverse proxy entirely: the request is
	// bridged onto the child process and the reply written directly.
	if b.Stdio != nil {
		g.serveStdio(w, r, b, mreq, body, entry, start, cop)
		return
	}
	// Thread routing details to ModifyResponse: tools/list inspection needs
	// server/method/client, the circuit breaker needs the server name.
	info := &reqInfo{server: sn, client: client, tool: entry.Tool}
	if mreq != nil {
		info.method, info.id = mreq.Method, mcp.RawID(body)
		info.cursor = listCursor(mreq)
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyReqInfo, info))
	entry.Allowed = true
	r.URL.Path = "/"
	if len(parts) > 1 {
		r.URL.Path = "/" + parts[1]
	}
	// Span the backend call; its context is threaded into the outbound request
	// so the injected trace context (and any instrumented backend's span)
	// parents on mcpx.proxy rather than the root request span.
	ctx, proxySpan := tracing.Tracer().Start(r.Context(), "mcpx.proxy",
		trace.WithAttributes(attribute.String("mcpx.transport", b.Config.Transport)))
	r = r.WithContext(ctx)
	// An http or sse backend gets request_timeout to answer (#182). The
	// OpenAPI server behind the same proxy applies request_timeout itself, to
	// its call to the REST API.
	if b.Config.Transport != "openapi" {
		wctx, stop := awaitReply(r.Context(), info, requestTimeout(b.Config), func() { g.bodyFailed(info) })
		defer stop()
		r = r.WithContext(wctx)
	}
	// Clients that accept SSE may receive a long-lived stream, which must
	// outlive the server's global WriteTimeout.
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		tracing.MarkStreaming(ctx)
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	}
	// For a cacheable tool the leader buffers the response so it can be stored;
	// captureWriter falls back to streaming the moment the response turns out
	// not to be a bounded JSON reply.
	if cop != nil {
		w.Header().Set(CacheHeader, "miss")
	}
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	// Write the audit entry even when the proxy aborts the request because a
	// reply grew past a limit mid-stream (ReverseProxy panics with
	// http.ErrAbortHandler to cut the client connection).
	defer func() {
		rec := recover()
		proxySpan.End()
		entry.DurationMs = time.Since(start).Milliseconds()
		entry.StatusCode = sw.status
		addAudit(&entry, info.dlp)
		entry.Findings = info.findings
		if info.blockReason != "" {
			entry.Allowed = false
			entry.Reason = info.blockReason
		} else if info.resultNote != "" {
			entry.Reason = info.resultNote
		}
		g.audit.Log(entry)
		if rec != nil {
			panic(rec)
		}
	}()
	if cop != nil && cop.lead {
		// A reply that will not be cached (a stream, an error status, a body
		// over cache.max_body_bytes) lets the followers go the moment that is
		// known; a reply that is cached lets them go with the entry once the
		// proxy has read it whole. Either way that is before the reply is
		// written to this request's own client, which may be slow to read it.
		cw := newCaptureWriter(sw, g.cache.MaxBodyBytes(), func() { g.releaseFlight(cop, nil) })
		b.Proxy.ServeHTTP(cw, r)
		g.releaseFlight(cop, g.storeCacheable(cop, cw.status, cw.Header().Get("Content-Type"), cw.body()))
		cw.finish()
	} else {
		b.Proxy.ServeHTTP(sw, r)
	}
}

// integrityDenial applies tool pinning to a tools/call. In enforce mode a call
// is refused when the tool's schema no longer matches its pin, or when the
// gateway has not seen the tool in a tools/list reply (so a client cannot
// reach a tool that was hidden, or one never advertised). Calls that policy
// could not read as a tool call are refused too: the pin cannot be checked.
func (g *Gateway) integrityDenial(server string, mreq *mcp.Request, tc *mcp.ToolCallParams) (string, bool) {
	if g.tools == nil || g.tools.Mode() != integrity.ModeEnforce || mreq.Method != mcp.MethodToolsCall {
		return "", false
	}
	if tc == nil {
		return string(policy.CodeToolNotPinned) + ": tools/call params cannot be read, so the tool cannot be checked against its pin", true
	}
	// A name with a lone surrogate escape decodes to U+FFFD here while the
	// backend may read it differently, so it cannot be matched to a pin.
	if strings.ContainsRune(tc.Name, utf8.RuneError) {
		return fmt.Sprintf("%s: tool name is not valid Unicode, so it cannot be matched to a pinned tool", policy.CodeToolNotPinned), true
	}
	switch g.tools.CheckCall(server, tc.Name) {
	case integrity.CallMutated:
		return fmt.Sprintf("%s: tool %q changed since it was pinned; blocked by inspection.tool_integrity: enforce", policy.CodeToolSchemaChanged, tc.Name), true
	case integrity.CallUnpinned:
		return fmt.Sprintf("%s: tool %q has not been seen in a tools/list reply from this server; list tools first (inspection.tool_integrity: enforce)", policy.CodeToolNotPinned, tc.Name), true
	}
	return "", false
}

// rejection is a request refused with HTTP 400 before policy evaluates it.
type rejection struct {
	method  string // the request's method, or "" when it was not read
	reason  string // human-readable
	code    policy.Code
	rpcCode int // JSON-RPC error code
}

// screen applies the fail-closed parsing rules to a request body. With
// inspection on, every request is parsed strictly. With a policy but no
// inspection, the checks that decide what policy sees are applied
// (policyAmbiguousRequest). Policy must never read a request differently
// from the backend, or fail to read it and allow it (#50). With neither, the
// gateway makes no decision about content and forwards as before. It returns
// the parsed request (nil when the body is not an MCP request) or why the
// body is refused. The conformance vectors in testdata/conformance run
// screen followed by policy.Engine.Evaluate.
func screen(body []byte, policyOn, inspect bool) (*mcp.Request, *rejection) {
	if inspect {
		if reason, code, rpc := ambiguousRequest(body); reason != "" {
			return nil, &rejection{reason: reason, code: code, rpcCode: rpc}
		}
	} else if policyOn {
		if reason, code, rpc := policyAmbiguousRequest(body); reason != "" {
			return nil, &rejection{reason: reason, code: code, rpcCode: rpc}
		}
	}
	mreq, _ := mcp.ParseRequest(body)
	if mreq != nil && mreq.Method == mcp.MethodToolsCall {
		// Policy reads tools/call params with Go's decoder, which matches keys
		// case-insensitively and keeps the last duplicate; a backend may not.
		// Refuse ambiguous name/arguments keys with or without a policy.
		if ambiguousToolCallParams(mreq.Params) {
			return nil, &rejection{method: mreq.Method, reason: "duplicate or case-variant keys in tools/call params", code: policy.CodeAmbiguousParams, rpcCode: -32602}
		}
		if policyOn || inspect {
			if reason := unusableToolCall(mreq); reason != "" {
				return nil, &rejection{method: mreq.Method, reason: reason, code: policy.CodeInvalidToolCall, rpcCode: -32602}
			}
		}
	}
	return mreq, nil
}

// jsonSpace is the whitespace JSON allows around a value (RFC 8259). Trimming
// anything more (bytes.TrimSpace also strips \v, \f, U+0085 and U+00A0) would
// validate bytes that the later parse of the untrimmed body rejects, so the
// request would skip policy while a lenient backend still reads it.
const jsonSpace = " \t\r\n"

// safeRPCID returns the request's id exactly as sent when it is a string, a
// number the gateway accepts as an id, or null, and nil (null) otherwise, so a
// rejection can be matched by the client without echoing an odd value.
func safeRPCID(body []byte) json.RawMessage {
	id := bytes.TrimSpace(mcp.RawID(body))
	if len(id) == 0 || !validRequestID(id) {
		return nil
	}
	return id
}

// validRequestID reports whether raw is a JSON-RPC id the gateway accepts: a
// string, null, or a number that fits a float64 and that an SSE reply can be
// matched against (see exactNumber).
func validRequestID(raw []byte) bool {
	switch {
	case raw[0] == '"' || string(raw) == "null":
		// null is accepted here only for safeRPCID, which echoes a null id in
		// a rejection; screenMessage refuses a null id before it gets here.
		return json.Valid(raw)
	case raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9'):
		if _, err := strconv.ParseFloat(string(raw), 64); err != nil {
			return false
		}
		_, ok := exactNumber(raw)
		return ok
	}
	return false
}

// writeRawRPCError writes a JSON-RPC error that echoes id exactly (null when
// id is empty).
func writeRawRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(mcp.NewRawErrorResponse(id, code, msg))
}

// ambiguousToolCallParams reports whether tools/call params have a name or
// arguments key that is duplicated or differs only in case, or any duplicate
// key at any depth.
func ambiguousToolCallParams(params json.RawMessage) bool {
	return mcp.CheckExactKeys(params, "name", "arguments") != nil || mcp.CheckNoDuplicateKeys(params) != nil
}

// ambiguousRequest returns why a request body is refused while inspection is
// on, with the JSON-RPC error code to use, or "". It is the strict form of
// screenMessage: every non-empty body must be exactly one JSON-RPC message.
func ambiguousRequest(body []byte) (string, policy.Code, int) {
	return screenMessage(body, true)
}

// policyAmbiguousRequest is the form of screenMessage applied when a policy is
// configured and inspection is off. It returns why the body is refused, with
// its reason code and the JSON-RPC error code, or "".
//
// It is deliberately narrower than ambiguousRequest in two ways, both of
// which leave policy nothing to misread: a body with no method key at all
// (an empty body, null, {}, a client response without result or error) is
// passed through; duplicate keys are only refused at the top level here and in
// tools/call params by screen (ambiguous_params), not elsewhere in the message.
func policyAmbiguousRequest(body []byte) (string, policy.Code, int) {
	return screenMessage(body, false)
}

// screenMessage decides whether body is a JSON-RPC message the gateway can
// read exactly as a backend would. Policy and inspection read the body with
// Go's JSON decoder. A body Go rejects (or reads differently) but a lenient
// backend accepts would skip them as "not MCP" or carry a call the policy
// never saw. The checks, and the reason code for each defect, are the same
// whether or not inspection is on (#71); strict adds only the checks listed
// below.
//
//   - no BOM, no trailing data, valid JSON, valid UTF-8, not a batch (MCP
//     removed batching in the 2025-06-18 revision);
//   - top-level jsonrpc, id, method and params keys match exactly;
//   - id is a string or a number that validRequestID accepts; null is refused;
//   - jsonrpc, method and the other typed fields decode, and a method key
//     holds a valid method string (mcp.ValidMethod).
//
// strict also refuses a duplicate key at any depth, a body that is not an
// object, and an object with no method, result or error. Without strict a
// body with no method key passes, because it names nothing to run.
func screenMessage(body []byte, strict bool) (string, policy.Code, int) {
	const parseErr, invalid = -32700, -32600
	if bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) {
		return "request body starts with a byte order mark", policy.CodeByteOrderMark, parseErr
	}
	t := bytes.Trim(body, jsonSpace)
	if len(t) == 0 {
		return "", "", 0
	}
	if t[0] == '[' {
		return "JSON-RPC batch requests are not supported", policy.CodeBatchUnsupported, invalid
	}
	if !utf8.Valid(t) {
		return "request body is not valid UTF-8", policy.CodeInvalidUTF8, parseErr
	}
	if !json.Valid(t) {
		return "request body is not a single valid JSON value", policy.CodeInvalidJSON, parseErr
	}
	if t[0] != '{' {
		// Valid JSON that is not an object. Without strict, null reads as no
		// request and passes; a string, number or boolean cannot be decoded as
		// one and is refused.
		if strict || string(t) != "null" {
			return "request is not a JSON-RPC message object", policy.CodeInvalidMessage, invalid
		}
		return "", "", 0
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method json.RawMessage `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := dec.Decode(&msg); err != nil {
		return "request body is not valid JSON-RPC", policy.CodeInvalidJSON, parseErr
	}
	if _, err := dec.Token(); err != io.EOF {
		return "request body has data after the JSON-RPC message", policy.CodeInvalidJSON, parseErr
	}
	if mcp.CheckExactKeys(t, "jsonrpc", "id", "method", "params") != nil {
		return "request has duplicate or case-variant JSON-RPC keys", policy.CodeAmbiguousKeys, invalid
	}
	if id := bytes.TrimSpace(msg.ID); string(id) == "null" {
		return "request id must not be null", policy.CodeInvalidID, invalid
	} else if len(id) > 0 && !validRequestID(id) {
		return "request id must be a string or a number of at most 64 characters that fits a float64", policy.CodeInvalidID, invalid
	}
	req, err := mcp.ParseRequest(t)
	if err != nil {
		return "request is not a valid JSON-RPC message: " + err.Error(), policy.CodeInvalidMessage, invalid
	}
	if len(msg.Method) == 0 {
		if strict && len(msg.Result) == 0 && len(msg.Error) == 0 {
			return "message has no method, result or error", policy.CodeInvalidMessage, invalid
		}
	} else if !methodKeyIsString(t) {
		// "method": null and "" read as no method, so the body would skip
		// policy as "not MCP" while a lenient backend may read the key
		// differently (#70).
		return "request method is not a non-empty string without surrounding whitespace or control characters", policy.CodeInvalidMessage, invalid
	}
	if strict && mcp.CheckNoDuplicateKeys(t) != nil {
		// A duplicate inside tools/call params is reported as such by screen
		// (ambiguous_params), in both modes.
		if req == nil || req.Method != mcp.MethodToolsCall || !ambiguousToolCallParams(req.Params) {
			return "request has duplicate or case-variant JSON-RPC keys", policy.CodeAmbiguousKeys, invalid
		}
	}
	return "", "", 0
}

// methodKeyIsString reports whether the top-level object t either has no
// "method" key or has one whose value is a readable method string (see
// mcp.ValidMethod). It looks at the raw value: decoding into a string would
// accept null as "". The checks before it have already judged the cases it
// lets through: a body that is not an object or does not decode, and
// duplicate or case-variant keys.
func methodKeyIsString(t []byte) bool {
	var msg struct {
		Method json.RawMessage `json:"method"`
	}
	if json.Unmarshal(t, &msg) != nil || len(msg.Method) == 0 {
		return true
	}
	var m string
	return msg.Method[0] == '"' && json.Unmarshal(msg.Method, &m) == nil && mcp.ValidMethod(m)
}

// unusableToolCall returns why a tools/call cannot be evaluated, or "": params
// that do not parse (missing, wrong type, arguments not an object, name not a
// string) or an empty name. arguments null or absent is fine. Argument keys
// that differ only in case are policy's concern (policy.checkArgKeys).
func unusableToolCall(req *mcp.Request) string {
	tc, err := mcp.ParseToolCall(req)
	if err != nil || tc == nil || tc.Name == "" {
		return "tools/call params are not valid"
	}
	return ""
}

// serveStdio bridges one HTTP request onto a stdio backend. Auth, rate
// limiting, policy, and the circuit breaker have already run by the time we
// get here; this handles transport translation, feeds the breaker, and
// applies the same tools/list inspection the reverse proxy path gets.
func (g *Gateway) serveStdio(w http.ResponseWriter, r *http.Request, b *Backend, mreq *mcp.Request, body []byte, entry audit.Entry, start time.Time, cop *cacheOp) {
	finish := func(status int) {
		entry.StatusCode = status
		entry.DurationMs = time.Since(start).Milliseconds()
		g.audit.Log(entry)
	}
	if r.Method != http.MethodPost {
		finish(http.StatusMethodNotAllowed)
		httperr.Write(w, http.StatusMethodNotAllowed, httperr.CodeBadRequest, "stdio backends accept POST only")
		return
	}
	if mreq == nil {
		finish(http.StatusBadRequest)
		httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "stdio backends require a JSON-RPC request body")
		return
	}
	// Notifications expect no reply; 202 mirrors the Streamable HTTP spec.
	if mreq.ID == nil {
		if err := b.Stdio.Notify(body); err != nil {
			g.recordBackendFailure(b.Name)
			finish(http.StatusBadGateway)
			httperr.Write(w, http.StatusBadGateway, httperr.CodeUpstreamError, "upstream error: "+err.Error())
			return
		}
		entry.Allowed = true
		finish(http.StatusAccepted)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	_, proxySpan := tracing.Tracer().Start(r.Context(), "mcpx.proxy",
		trace.WithAttributes(attribute.String("mcpx.transport", "stdio")))
	respBody, err := b.Stdio.Call(r.Context(), body)
	proxySpan.End()
	if err != nil {
		if errors.Is(err, stdio.ErrReplyTooLarge) {
			entry.Allowed = false
			entry.Reason = err.Error()
		}
		g.recordBackendFailure(b.Name)
		finish(http.StatusBadGateway)
		httperr.WriteRPC(w, http.StatusBadGateway, mreq.ID, -32000, "upstream error: "+err.Error())
		return
	}
	limit, name := g.limits.MaxResponseBytes, "limits.max_response_bytes"
	if mreq.Method == mcp.MethodToolsList {
		limit, name = g.limits.MaxToolsListBytes, "limits.max_tools_list_bytes"
	}
	if int64(len(respBody)) > limit {
		reason := fmt.Sprintf("%s reply of %d bytes is over %s (%d)", mreq.Method, len(respBody), name, limit)
		g.recordBackendFailure(b.Name)
		entry.Allowed = false
		entry.Reason = "reply blocked: " + reason
		finish(http.StatusBadGateway)
		httperr.WriteRPC(w, http.StatusBadGateway, mreq.ID, -32000, "reply blocked: "+reason)
		return
	}
	if br := g.breakers.Get(b.Name); br != nil {
		br.RecordSuccess()
		g.setBreakerMetric(b.Name, br)
	}
	if g.dlpResults() && mreq.Method == mcp.MethodToolsCall && !g.dlp.allow[entry.Tool] {
		out, f, reason := g.filterResult(respBody)
		addAudit(&entry, f)
		g.recordDLP(b.Name, "result", g.dlp.results, f)
		if reason != "" {
			entry.Allowed = false
			entry.Reason = reason
			finish(http.StatusBadGateway)
			httperr.WriteRPC(w, http.StatusBadGateway, mreq.ID, -32000, reason)
			return
		}
		respBody = out
	}
	if g.inspect && mreq.Method == mcp.MethodToolsList {
		newBody, err := g.processToolsList(b.Name, entry.Client, respBody, nil, listCursor(mreq))
		if err != nil {
			reason := "tools/list blocked, reply cannot be inspected: " + err.Error()
			entry.Allowed = false
			entry.Reason = reason
			finish(http.StatusBadGateway)
			resp := mcp.NewRawErrorResponse(mcp.RawID(body), -32000,
				"tools/list reply could not be inspected and was blocked: "+err.Error())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			json.NewEncoder(w).Encode(resp)
			return
		}
		respBody = newBody
	}
	if g.results != "" && mreq.Method == mcp.MethodToolsCall {
		rinfo := &reqInfo{server: b.Name, client: entry.Client, tool: entry.Tool, id: mcp.RawID(body)}
		var rc resultCheck
		if int64(len(respBody)) > g.resultCap {
			rc.cannot = fmt.Sprintf("reply is over inspection.max_result_scan_bytes (%d)", g.resultCap)
		} else {
			rc = g.checkResult(b.Name, entry.Tool, respBody)
		}
		block, auditReason, clientMsg := g.resultVerdict(rinfo, rc)
		entry.Findings = rinfo.findings
		if block {
			entry.Allowed = false
			entry.Reason = auditReason
			finish(http.StatusBadGateway)
			httperr.WriteRPC(w, http.StatusBadGateway, mreq.ID, -32000, clientMsg)
			return
		}
		if rinfo.resultNote != "" {
			entry.Reason = rinfo.resultNote
		}
	}
	entry.Allowed = true
	if cop != nil {
		w.Header().Set(CacheHeader, "miss")
		if cop.lead {
			// Before the write below, so a client that is slow to read the
			// reply does not keep the followers waiting.
			g.releaseFlight(cop, g.storeCacheable(cop, http.StatusOK, "application/json", respBody))
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
	finish(http.StatusOK)
	w.Write(respBody)
}

// modifyResponse inspects tools/list responses, applying schema-integrity
// pinning and policy-based tool filtering before the body reaches the client.
// All other responses pass through untouched.
func (g *Gateway) modifyResponse(resp *http.Response) error {
	// The gateway is the only source of CORS headers on /mcp/ replies. A
	// backend's own Access-Control-* headers would be added to the gateway's
	// (a second Allow-Origin value, or credentials the gateway never
	// allowed). A backend's WWW-Authenticate still reaches the client, as
	// before, but the gateway does not list it in Expose-Headers, so page
	// JavaScript cannot read it. The gateway's own 401 is written before the
	// proxy runs and is not affected.
	for k := range resp.Header {
		if strings.HasPrefix(k, "Access-Control-") {
			delete(resp.Header, k)
		}
	}
	if len(resp.Header.Values("WWW-Authenticate")) > 0 {
		cors.MarkUpstreamChallenge(resp.Request.Context())
	}
	info, _ := resp.Request.Context().Value(ctxKeyReqInfo).(*reqInfo)
	// The headers are here. An event stream is free of request_timeout from
	// now on; for any other reply the rest of the time applies to its body.
	if info != nil && info.reply != nil {
		if err := info.reply.started(resp); err != nil {
			return err
		}
	}
	inspecting := g.inspect && info != nil && info.method == mcp.MethodToolsList
	// A reply over a size limit is refused before the breaker is fed, so it
	// counts as a failure (the 502 it becomes is >= 500).
	var limitErr error
	if info != nil && !inspecting {
		limitErr = g.limitResponse(resp, info)
	}
	// Feed the circuit breaker: a 5xx counts as a backend failure, anything
	// else proves the backend alive. For a plain reply from an http or sse
	// backend that proof waits until the body has been read to its end: a
	// body that stalls past request_timeout or grows past a size limit is a
	// failure, and a success counted here first would wipe the failures
	// before it, so a backend that always stalls after its headers would
	// never open the circuit. A body that ends early for another reason (the
	// backend reset the connection, the client left) counts as neither: a
	// client that gives up on a stalled reply looks the same as one that
	// abandons a good one, and counting it as a success would let impatient
	// clients keep a dead backend's circuit closed. The late success only
	// resets the failure count of a closed circuit: one
	// that has opened in the meantime stays open.
	//
	// The request that probes a half-open circuit is the exception, because
	// a half-open circuit refuses everything else until its probe has an
	// outcome, and the gateway reads a body no faster than the client takes
	// it. So the probe is judged here: a success once the first byte of the
	// body is in (or the body is empty), a failure when the body broke off
	// before that. If the body of a probe that succeeded then stalls or is
	// cut for its size, bodyFailed opens the circuit again.
	if info != nil && info.blockReason == "" {
		if br := g.breakers.Get(info.server); br != nil {
			w := info.reply
			switch {
			case resp.StatusCode >= http.StatusInternalServerError:
				g.recordBackendFailure(info.server)
				if w != nil {
					w.counted = true
				}
			case w != nil && w.watched && br.State() == breaker.StateHalfOpen:
				if w.broken {
					g.recordBackendFailure(info.server)
					w.counted = true
				} else {
					w.probe = true
					br.RecordSuccess()
					g.setBreakerMetric(info.server, br)
				}
			case w != nil && w.watched:
				w.onBodyEnd = func() {
					br.RecordLateSuccess()
					g.setBreakerMetric(info.server, br)
				}
			default:
				br.RecordSuccess()
				g.setBreakerMetric(info.server, br)
			}
		}
	}
	if limitErr != nil || info == nil {
		return limitErr
	}
	// info.method is empty for a request that is not an MCP message (a GET
	// that resumes or opens a stream): its replies are checked for secrets too.
	if g.dlpResults() && (info.method == mcp.MethodToolsCall || info.method == "") && !g.dlp.allow[info.tool] {
		if err := g.dlpResponse(resp, info); err != nil {
			return err
		}
	}
	if g.results != "" && info.method == mcp.MethodToolsCall && info.blockReason == "" {
		return g.inspectToolResult(resp, info)
	}
	if inspecting {
		return g.inspectToolsListResponse(resp, info)
	}
	return nil
}

// dropClientHopHeaders removes the headers a client named in its Connection
// header (RFC 9110 section 7.6.1) and keeps only the connection options
// close and keep-alive there. ReverseProxy does the same removal, but after
// the director has run, so a client could otherwise name a header the
// gateway sets (injected credentials, the tools/list Accept pin, trace
// context) and have it deleted before the request reaches the backend.
//
// Protocol upgrades are refused: the Upgrade header and the upgrade option
// are dropped. After a 101 response ReverseProxy splices the two connections
// together, and nothing after that would pass policy checks, tool integrity
// pinning or tools/list filtering. mcpx does not proxy WebSocket.
func dropClientHopHeaders(h http.Header) {
	h.Del("Upgrade")
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return
	}
	var keep []string
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			tok = textproto.TrimString(tok)
			if tok == "" {
				continue
			}
			switch strings.ToLower(tok) {
			case "close", "keep-alive":
				keep = append(keep, tok)
			case "upgrade":
				// dropped: see above
			default:
				h.Del(tok)
			}
		}
	}
	if len(keep) == 0 {
		h.Del("Connection")
		return
	}
	h.Set("Connection", strings.Join(keep, ", "))
}

// listCursor returns the pagination cursor of a tools/list request, or "".
func listCursor(req *mcp.Request) string {
	if req == nil || req.Method != mcp.MethodToolsList {
		return ""
	}
	if len(bytes.TrimSpace(req.Params)) == 0 {
		return ""
	}
	// A cursor spelled in a way a stricter backend could read differently
	// (duplicate or case-variant key, null, not a string) must not make the
	// gateway take a continuation page for a first one.
	var p struct {
		Cursor json.RawMessage `json:"cursor"`
	}
	if mcp.CheckExactKeys(req.Params, "cursor") != nil || json.Unmarshal(req.Params, &p) != nil {
		return integrity.InvalidCursor
	}
	if t := bytes.TrimSpace(p.Cursor); len(t) == 0 {
		return ""
	} else if string(t) == "null" {
		return integrity.InvalidCursor
	}
	var c string
	if json.Unmarshal(p.Cursor, &c) != nil {
		return integrity.InvalidCursor
	}
	return c
}

// Package metrics provides Prometheus-compatible metrics for mcpx.
//
// Exposes request counts, latencies, tool usage, policy decisions,
// and per-server stats at /metrics in Prometheus exposition format.
// Zero external dependencies — uses only the Go standard library.
package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Collector holds all gateway metrics in memory.
type Collector struct {
	mu sync.RWMutex

	// Counters
	requestsTotal   map[string]*atomic.Int64 // label: server,method,status
	toolCallsTotal  map[string]*atomic.Int64 // label: server,tool,decision[,client]
	policyDecisions map[string]*atomic.Int64 // label: server,decision (allow/deny)
	authFailures    atomic.Int64
	rateLimitHits   atomic.Int64
	breakerTrips    atomic.Int64
	breakerState    map[string]*atomic.Int64       // label: server; 0 closed, 1 open, 2 half-open
	cacheLookups    map[string]*atomic.Int64       // label: server,tool,result (hit/miss)
	dlpFindings     map[string]*atomic.Int64       // label: server,direction,rule,action
	toolLabels      map[string]map[string]struct{} // server -> tool names that own a label
	cacheEvictions  atomic.Int64
	cacheEntries    atomic.Int64

	// Histograms (simplified: count + sum for averages, plus buckets)
	latencySum     map[string]*atomic.Int64            // microseconds, label: server
	latencyCount   map[string]*atomic.Int64            // label: server
	latencyBuckets map[string]map[string]*atomic.Int64 // label: server -> bucket -> count

	// Gauges
	activeConnections atomic.Int64
	startTime         time.Time
	serversRegistered atomic.Int64

	// infoLabels is the ready-escaped label set of mcpx_info, nil until
	// SetBuildInfo is called.
	infoLabels atomic.Pointer[string]
}

// bucketBounds defines latency histogram bucket boundaries in milliseconds.
var bucketBounds = []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 10000}

// New creates a new metrics Collector.
func New() *Collector {
	return &Collector{
		requestsTotal:   make(map[string]*atomic.Int64),
		toolCallsTotal:  make(map[string]*atomic.Int64),
		policyDecisions: make(map[string]*atomic.Int64),
		breakerState:    make(map[string]*atomic.Int64),
		cacheLookups:    make(map[string]*atomic.Int64),
		dlpFindings:     make(map[string]*atomic.Int64),
		toolLabels:      make(map[string]map[string]struct{}),
		latencySum:      make(map[string]*atomic.Int64),
		latencyCount:    make(map[string]*atomic.Int64),
		latencyBuckets:  make(map[string]map[string]*atomic.Int64),
		startTime:       time.Now(),
	}
}

// RecordRequest records a proxied request with its outcome.
func (c *Collector) RecordRequest(server, method string, status int, duration time.Duration) {
	// Request counter
	label := fmt.Sprintf("server=%q,method=%q,status_code=%q", server, method, statusGroup(status))
	c.getOrCreateCounter(c.requestsTotal, label).Add(1)

	// Latency histogram
	us := duration.Microseconds()
	c.getOrCreateCounter(c.latencySum, server).Add(us)
	c.getOrCreateCounter(c.latencyCount, server).Add(1)

	ms := float64(duration.Milliseconds())
	c.mu.Lock()
	if _, ok := c.latencyBuckets[server]; !ok {
		c.latencyBuckets[server] = make(map[string]*atomic.Int64)
	}
	for _, bound := range bucketBounds {
		if ms <= bound {
			key := fmt.Sprintf("%.0f", bound)
			if _, ok := c.latencyBuckets[server][key]; !ok {
				c.latencyBuckets[server][key] = &atomic.Int64{}
			}
			c.latencyBuckets[server][key].Add(1)
		}
	}
	// +Inf bucket
	key := "+Inf"
	if _, ok := c.latencyBuckets[server][key]; !ok {
		c.latencyBuckets[server][key] = &atomic.Int64{}
	}
	c.latencyBuckets[server][key].Add(1)
	c.mu.Unlock()
}

// MaxToolLabelsPerServer caps the distinct tool names that get their own
// series per server in the tool-labelled metrics. Further names are counted
// under OverflowToolLabel, so a client cannot grow the series set (and memory)
// by calling made-up tools. Names the gateway has not seen in the server's
// tools/list are already folded to OverflowToolLabel by the proxy when
// inspection.tool_integrity is on; this cap is the backstop for the rest.
const MaxToolLabelsPerServer = 256

// OverflowToolLabel is the tool label for calls to names that are unknown or
// over the per-server cap.
const OverflowToolLabel = "other"

// MaxToolLabelBytes is the longest tool name that can be a label. A longer
// name is counted as OverflowToolLabel, so a client cannot spend memory with
// a few huge names (request bodies may be megabytes).
const MaxToolLabelBytes = 128

// boundTool returns the tool label to use: the name itself while the server
// has fewer than MaxToolLabelsPerServer labelled names (or the name already
// has one) and is at most MaxToolLabelBytes long, else OverflowToolLabel.
func (c *Collector) boundTool(server, tool string) string {
	if tool == OverflowToolLabel || len(tool) > MaxToolLabelBytes {
		return OverflowToolLabel
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	names := c.toolLabels[server]
	if _, ok := names[tool]; ok {
		return tool
	}
	if len(names) >= MaxToolLabelsPerServer {
		return OverflowToolLabel
	}
	if names == nil {
		names = make(map[string]struct{})
		c.toolLabels[server] = names
	}
	names[tool] = struct{}{}
	return tool
}

// RecordToolCall records a tool invocation and its policy decision. The
// client label is omitted when empty (auth disabled or identity-less);
// cardinality stays bounded because clients are config-enumerated or a
// small set of OAuth subjects, and the tool label is capped per server (see
// MaxToolLabelsPerServer).
func (c *Collector) RecordToolCall(server, tool, decision, client string) {
	tool = c.boundTool(server, tool)
	label := fmt.Sprintf("server=%q,tool=%q,decision=%q", server, tool, decision)
	if client != "" {
		label = fmt.Sprintf("server=%q,tool=%q,decision=%q,client=%q", server, tool, decision, client)
	}
	c.getOrCreateCounter(c.toolCallsTotal, label).Add(1)

	policyLabel := fmt.Sprintf("server=%q,decision=%q", server, decision)
	c.getOrCreateCounter(c.policyDecisions, policyLabel).Add(1)
}

// RecordDLP counts n findings of one DLP rule. direction is "argument" or
// "result"; action is "warn", "redact" or "block". Labels stay bounded: rule
// ids are the built-in ids plus the custom rule names from the config file,
// never matched text.
func (c *Collector) RecordDLP(server, direction, rule, action string, n int) {
	label := fmt.Sprintf("server=%q,direction=%q,rule=%q,action=%q", server, direction, rule, action)
	c.getOrCreateCounter(c.dlpFindings, label).Add(int64(n))
}

// RecordAuthFailure increments the auth failure counter.
func (c *Collector) RecordAuthFailure() {
	c.authFailures.Add(1)
}

// RecordRateLimitHit increments the rate limit counter.
func (c *Collector) RecordRateLimitHit() {
	c.rateLimitHits.Add(1)
}

// RecordBreakerTrip increments the circuit-breaker trip counter.
func (c *Collector) RecordBreakerTrip() {
	c.breakerTrips.Add(1)
}

// SetBreakerState records a backend's breaker state
// (0 closed, 1 open, 2 half-open).
func (c *Collector) SetBreakerState(server string, state int64) {
	label := fmt.Sprintf("server=%q", server)
	c.getOrCreateCounter(c.breakerState, label).Store(state)
}

// RecordCacheLookup records a response-cache lookup for a tool. result is
// "hit" or "miss"; cardinality is bounded because only tools explicitly
// opted into caching are ever looked up.
func (c *Collector) RecordCacheLookup(server, tool, result string) {
	tool = c.boundTool(server, tool)
	label := fmt.Sprintf("server=%q,tool=%q,result=%q", server, tool, result)
	c.getOrCreateCounter(c.cacheLookups, label).Add(1)
}

// SetCacheStats records current cache occupancy and the cumulative eviction
// count. Both are read from the store rather than counted here, so a store
// shared across reloads reports consistent numbers.
func (c *Collector) SetCacheStats(entries, evictions int64) {
	c.cacheEntries.Store(entries)
	c.cacheEvictions.Store(evictions)
}

// SetActiveConnections sets the current number of active connections.
func (c *Collector) SetActiveConnections(n int64) {
	c.activeConnections.Store(n)
}

// IncrActiveConnections atomically increments active connections.
func (c *Collector) IncrActiveConnections() {
	c.activeConnections.Add(1)
}

// DecrActiveConnections atomically decrements active connections.
func (c *Collector) DecrActiveConnections() {
	c.activeConnections.Add(-1)
}

// SetServersRegistered sets the number of registered backend servers.
func (c *Collector) SetServersRegistered(n int64) {
	c.serversRegistered.Store(n)
}

// SetBuildInfo sets the version and commit that mcpx_info reports. The
// gateway calls it once at startup with the values `mcpx version` prints.
// An empty value is reported as "unknown", which is also what a collector
// reports when this was never called.
func (c *Collector) SetBuildInfo(version, commit string) {
	labels := fmt.Sprintf(`version="%s",commit="%s"`, infoLabelValue(version), infoLabelValue(commit))
	c.infoLabels.Store(&labels)
}

// infoLabelValue makes a build-time string safe as a label value in the
// Prometheus text format. The format has three escapes (backslash, double
// quote, line feed). ASCII control characters (U+0000-U+001F and DEL) have
// none, so they become spaces, and a run of invalid UTF-8 bytes becomes one
// U+FFFD. Other characters, the C1 controls and U+2028/U+2029 included, are
// kept: they do not end a line in the text format.
func infoLabelValue(s string) string {
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Handler returns an http.HandlerFunc that serves /metrics in Prometheus format.
func (c *Collector) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

		var b strings.Builder

		// Gateway info
		b.WriteString("# HELP mcpx_info Gateway metadata.\n")
		b.WriteString("# TYPE mcpx_info gauge\n")
		info := `version="unknown",commit="unknown"`
		if p := c.infoLabels.Load(); p != nil {
			info = *p
		}
		fmt.Fprintf(&b, "mcpx_info{%s} 1\n\n", info)

		// Uptime
		b.WriteString("# HELP mcpx_uptime_seconds Gateway uptime in seconds.\n")
		b.WriteString("# TYPE mcpx_uptime_seconds gauge\n")
		fmt.Fprintf(&b, "mcpx_uptime_seconds %.1f\n\n", time.Since(c.startTime).Seconds())

		// Active connections
		b.WriteString("# HELP mcpx_active_connections Current number of active connections.\n")
		b.WriteString("# TYPE mcpx_active_connections gauge\n")
		fmt.Fprintf(&b, "mcpx_active_connections %d\n\n", c.activeConnections.Load())

		// Servers registered
		b.WriteString("# HELP mcpx_servers_registered Number of registered backend servers.\n")
		b.WriteString("# TYPE mcpx_servers_registered gauge\n")
		fmt.Fprintf(&b, "mcpx_servers_registered %d\n\n", c.serversRegistered.Load())

		// Request totals
		b.WriteString("# HELP mcpx_requests_total Total number of proxied requests.\n")
		b.WriteString("# TYPE mcpx_requests_total counter\n")
		c.writeCounterMap(&b, "mcpx_requests_total", c.requestsTotal)
		b.WriteString("\n")

		// Tool calls
		b.WriteString("# HELP mcpx_tool_calls_total Total tool invocations by outcome.\n")
		b.WriteString("# TYPE mcpx_tool_calls_total counter\n")
		c.writeCounterMap(&b, "mcpx_tool_calls_total", c.toolCallsTotal)
		b.WriteString("\n")

		// DLP findings
		b.WriteString("# HELP mcpx_dlp_findings_total Secrets and sensitive values found by inspection.dlp, by rule.\n")
		b.WriteString("# TYPE mcpx_dlp_findings_total counter\n")
		c.writeCounterMap(&b, "mcpx_dlp_findings_total", c.dlpFindings)
		b.WriteString("\n")

		// Policy decisions
		b.WriteString("# HELP mcpx_policy_decisions_total Policy evaluation outcomes.\n")
		b.WriteString("# TYPE mcpx_policy_decisions_total counter\n")
		c.writeCounterMap(&b, "mcpx_policy_decisions_total", c.policyDecisions)
		b.WriteString("\n")

		// Auth failures
		b.WriteString("# HELP mcpx_auth_failures_total Total authentication failures.\n")
		b.WriteString("# TYPE mcpx_auth_failures_total counter\n")
		fmt.Fprintf(&b, "mcpx_auth_failures_total %d\n\n", c.authFailures.Load())

		// Rate limit hits
		b.WriteString("# HELP mcpx_rate_limit_hits_total Total rate limit rejections.\n")
		b.WriteString("# TYPE mcpx_rate_limit_hits_total counter\n")
		fmt.Fprintf(&b, "mcpx_rate_limit_hits_total %d\n\n", c.rateLimitHits.Load())

		// Circuit breaker
		b.WriteString("# HELP mcpx_breaker_trips_total Times a backend circuit breaker opened.\n")
		b.WriteString("# TYPE mcpx_breaker_trips_total counter\n")
		fmt.Fprintf(&b, "mcpx_breaker_trips_total %d\n\n", c.breakerTrips.Load())

		b.WriteString("# HELP mcpx_breaker_state Backend breaker state (0 closed, 1 open, 2 half-open).\n")
		b.WriteString("# TYPE mcpx_breaker_state gauge\n")
		c.writeCounterMap(&b, "mcpx_breaker_state", c.breakerState)
		b.WriteString("\n")

		// Response cache
		b.WriteString("# HELP mcpx_cache_lookups_total Response-cache lookups by outcome.\n")
		b.WriteString("# TYPE mcpx_cache_lookups_total counter\n")
		c.writeCounterMap(&b, "mcpx_cache_lookups_total", c.cacheLookups)
		b.WriteString("\n")

		b.WriteString("# HELP mcpx_cache_entries Response-cache entries currently held.\n")
		b.WriteString("# TYPE mcpx_cache_entries gauge\n")
		fmt.Fprintf(&b, "mcpx_cache_entries %d\n\n", c.cacheEntries.Load())

		b.WriteString("# HELP mcpx_cache_evictions_total Entries evicted from the response cache for capacity.\n")
		b.WriteString("# TYPE mcpx_cache_evictions_total counter\n")
		fmt.Fprintf(&b, "mcpx_cache_evictions_total %d\n\n", c.cacheEvictions.Load())

		// Latency histograms
		b.WriteString("# HELP mcpx_request_duration_ms Request latency in milliseconds.\n")
		b.WriteString("# TYPE mcpx_request_duration_ms histogram\n")
		c.mu.RLock()
		servers := make([]string, 0, len(c.latencyBuckets))
		for s := range c.latencyBuckets {
			servers = append(servers, s)
		}
		sort.Strings(servers)
		for _, server := range servers {
			buckets := c.latencyBuckets[server]
			for _, bound := range bucketBounds {
				key := fmt.Sprintf("%.0f", bound)
				if counter, ok := buckets[key]; ok {
					fmt.Fprintf(&b, "mcpx_request_duration_ms_bucket{server=%q,le=\"%.0f\"} %d\n",
						server, bound, counter.Load())
				}
			}
			if counter, ok := buckets["+Inf"]; ok {
				fmt.Fprintf(&b, "mcpx_request_duration_ms_bucket{server=%q,le=\"+Inf\"} %d\n",
					server, counter.Load())
			}
			if sum, ok := c.latencySum[server]; ok {
				fmt.Fprintf(&b, "mcpx_request_duration_ms_sum{server=%q} %.3f\n",
					server, float64(sum.Load())/1000.0)
			}
			if count, ok := c.latencyCount[server]; ok {
				fmt.Fprintf(&b, "mcpx_request_duration_ms_count{server=%q} %d\n",
					server, count.Load())
			}
		}
		c.mu.RUnlock()

		w.Write([]byte(b.String()))
	}
}

// getOrCreateCounter lazily creates atomic counters for label combinations.
func (c *Collector) getOrCreateCounter(m map[string]*atomic.Int64, key string) *atomic.Int64 {
	c.mu.RLock()
	if counter, ok := m[key]; ok {
		c.mu.RUnlock()
		return counter
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if counter, ok := m[key]; ok {
		return counter
	}
	counter := &atomic.Int64{}
	m[key] = counter
	return counter
}

// writeCounterMap writes all entries in a counter map in sorted order.
func (c *Collector) writeCounterMap(b *strings.Builder, name string, m map[string]*atomic.Int64) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		fmt.Fprintf(b, "%s{%s} %d\n", name, k, m[k].Load())
	}
}

// statusGroup maps HTTP status codes to groups for low-cardinality labels.
func statusGroup(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500:
		return "5xx"
	default:
		return "other"
	}
}

// Package ratelimit provides request rate limiting for the MCP gateway.
// Supports global rate limits and per-tool rate limits.
package ratelimit

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/httperr"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// maxToolLimiters caps how many tools get a limiter of their own. Tool names
// come from the client, so without a cap a caller could grow the map without
// bound by sending a new name each time (#109). Real servers expose far fewer
// tools than this.
const maxToolLimiters = 1024

// maxToolNameLen is the longest name, in bytes, kept as a map key. The MCP
// spec says tool names SHOULD be 1 to 128 characters from an ASCII set; a
// longer name shares the overflow limiter so one stored key can't pin up to a
// whole request body in memory.
const maxToolNameLen = 128

// sweepInterval is the least time between two sweeps of a full table.
const sweepInterval = time.Second

type Limiter struct {
	cfg    config.RateLimitConfig
	global *rate.Limiter
	// tools holds one limiter per tool name, at most maxToolLimiters of them.
	// When the table is full, a sweep drops entries whose bucket has refilled
	// (they behave exactly like a new limiter), at most once per
	// sweepEvery. Names that still find no room share overflow.
	tools      map[string]*rate.Limiter
	overflow   *rate.Limiter
	toolsMu    sync.RWMutex
	lastSweep  time.Time
	sweepEvery time.Duration
}

func New(cfg config.RateLimitConfig) *Limiter {
	l := &Limiter{cfg: cfg, tools: make(map[string]*rate.Limiter), sweepEvery: sweepInterval}
	l.overflow = l.newToolLimiter()
	if cfg.RPS > 0 {
		l.global = rate.NewLimiter(rate.Limit(cfg.RPS), max(cfg.Burst, 1))
	}
	return l
}

// Middleware applies the global limit and then the per-tool limit.
func (l *Limiter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return l.Global()(l.PerTool()(next))
	}
}

// Global applies only the global limit. It never reads the request body, so
// it can sit in front of a body size cap: a request over the limit is refused
// before any of its body is read.
func (l *Limiter) Global() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !l.cfg.Enabled {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if l.global != nil && !l.global.Allow() {
				w.Header().Set("Retry-After", "1")
				httperr.Write(w, http.StatusTooManyRequests, httperr.CodeRateLimited, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// PerTool applies only the per-tool limit. It reads the request body to find
// the tool name, so put a body size cap in front of it.
func (l *Limiter) PerTool() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !l.cfg.Enabled || !l.cfg.PerTool {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "failed to read request")
					return
				}
				r.Body = io.NopCloser(newBytesReader(body))
				req, _ := mcp.ParseRequest(body)
				if req != nil && req.Method == mcp.MethodToolsCall {
					tc, _ := mcp.ParseToolCall(req)
					if tc != nil && !l.getToolLimiter(tc.Name).Allow() {
						w.Header().Set("Retry-After", "1")
						httperr.WriteRPC(w, http.StatusTooManyRequests, req.ID, -32000, "rate limit exceeded for tool: "+quoteToolName(tc.Name))
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (l *Limiter) getToolLimiter(tool string) *rate.Limiter {
	if len(tool) > maxToolNameLen {
		return l.overflow
	}
	now := time.Now()
	l.toolsMu.RLock()
	lim, ok := l.tools[tool]
	// A full table only frees room in a sweep, so until the next sweep is
	// due an unknown name can go to overflow without the write lock.
	noRoom := len(l.tools) >= maxToolLimiters && now.Sub(l.lastSweep) < l.sweepEvery
	l.toolsMu.RUnlock()
	if ok {
		return lim
	}
	if noRoom {
		return l.overflow
	}
	l.toolsMu.Lock()
	defer l.toolsMu.Unlock()
	if lim, ok = l.tools[tool]; ok {
		return lim
	}
	if len(l.tools) >= maxToolLimiters && now.Sub(l.lastSweep) >= l.sweepEvery {
		l.sweepLocked(now)
	}
	if len(l.tools) >= maxToolLimiters {
		return l.overflow
	}
	lim = l.newToolLimiter()
	l.tools[tool] = lim
	return lim
}

// sweepLocked drops limiters whose bucket is full again. Such a limiter is
// indistinguishable from a new one, so dropping it changes no decision; it
// only frees room, so names sent once and then left idle can't hold the
// table and push real tools into overflow. A request that fetched the old
// limiter just before the sweep may still take its token from it, so a sweep
// can give at most one extra token per such in-flight request. Callers hold
// toolsMu for writing.
func (l *Limiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	for name, lim := range l.tools {
		if lim.TokensAt(now) >= float64(lim.Burst()) {
			delete(l.tools, name)
		}
	}
}

// newToolLimiter builds a limiter with tool_rps and tool_burst, falling back
// to the global rps and burst.
func (l *Limiter) newToolLimiter() *rate.Limiter {
	rps := l.cfg.ToolRPS
	if rps <= 0 {
		rps = l.cfg.RPS
	}
	burst := l.cfg.ToolBurst
	if burst <= 0 {
		burst = max(l.cfg.Burst, 1)
	}
	return rate.NewLimiter(rate.Limit(rps), burst)
}

// quoteToolName returns the name for an error message, cut to the longest
// name that gets its own limiter so a huge name isn't echoed back in full.
func quoteToolName(name string) string {
	if len(name) <= maxToolNameLen {
		return name
	}
	return strings.ToValidUTF8(name[:maxToolNameLen], "") + "..."
}

type bytesReader struct {
	data []byte
	pos  int
}

func newBytesReader(data []byte) *bytesReader { return &bytesReader{data: data} }
func (r *bytesReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

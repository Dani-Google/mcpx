package proxy

import (
	"math"
	"net/http"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

const (
	// defaultRequestTimeout is what an unset request_timeout means, for the
	// wait for an http or sse backend (replyWatch) and for the write deadline.
	// The stdio client and the OpenAPI server apply the same 30s default
	// themselves.
	defaultRequestTimeout = 30 * time.Second

	// writeGrace is the time a client gets to read a reply after the longest
	// wait the config allows for it.
	writeGrace = 30 * time.Second
)

// requestTimeout is the server's request_timeout, or the default when it is
// unset. Config validation rejects a negative value.
func requestTimeout(sc config.ServerConfig) time.Duration {
	if d := time.Duration(sc.RequestTimeout); d > 0 {
		return d
	}
	return defaultRequestTimeout
}

// replyBudget is the longest the config lets one request to b take from the
// moment it is forwarded until its reply has been written: request_timeout
// for the backend's answer, inspection.tools_list_timeout on top where the
// gateway reads the whole body before it writes anything (tools/list with
// pinning or list filtering, tools/call with inspection.tool_results; the
// timeout starts when the response headers arrive), then writeGrace for the
// write. A sum too large for a time.Duration is capped at the largest one.
func (g *Gateway) replyBudget(b *Backend, mreq *mcp.Request) time.Duration {
	parts := []time.Duration{requestTimeout(b.Config), writeGrace}
	if b.Stdio == nil && mreq != nil &&
		((g.inspect && mreq.Method == mcp.MethodToolsList) || (g.results != "" && mreq.Method == mcp.MethodToolsCall)) {
		parts = append(parts, g.inspectTimeout)
	}
	var d time.Duration
	for _, p := range parts {
		if p > math.MaxInt64-d {
			return math.MaxInt64
		}
		d += p
	}
	return d
}

// extendWriteDeadline gives the connection enough time for a reply that the
// config allows to take longer than the HTTP server's WriteTimeout.
//
// The server sets one write deadline per request, WriteTimeout after the
// request headers were read. A reply that arrives later cannot be written:
// the client gets an empty reply (#181). So when replyBudget is longer than
// WriteTimeout, the deadline moves to now plus that budget. A request whose
// budget fits keeps the server's deadline untouched: with the default
// request_timeout and cmd/mcpx's 60s WriteTimeout that is every request
// except a reply read whole for inspection. A server with no WriteTimeout
// has no deadline to extend and gets none.
//
// It is called only for a request that passed authentication, rate limiting
// and policy, so a client that is refused there cannot use it to hold a
// connection for longer than WriteTimeout. It is called before the response
// cache and the circuit breaker, because a cache follower waits there: a
// cache hit and a circuit-open 503 therefore have the longer deadline too.
//
// The budget has no term for inspection.dlp reading an http tools/call reply
// whole: it needs none, because request_timeout covers the whole of a plain
// reply from an http or sse backend, body included (replyWatch).
//
// A cache follower that is handed its leader's reply keeps the deadline it
// has. For an http or sse backend that covers the backend's part of the
// wait: a reply is only shared when the leader read it whole, which
// request_timeout bounds (replyWatch), and the follower arrived after the
// leader had started. It does not cover a leader that is then slow to hand
// the reply over: the flight is released only after the leader has written
// the reply to its own client, so a leader whose client reads slowly keeps
// its followers waiting for that too.
func (g *Gateway) extendWriteDeadline(w http.ResponseWriter, r *http.Request, b *Backend, mreq *mcp.Request) {
	srv, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	if srv == nil || srv.WriteTimeout <= 0 {
		return
	}
	if budget := g.replyBudget(b, mreq); budget > srv.WriteTimeout {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(budget))
	}
}

// restartWriteDeadline starts the request's time budget again from now, for a
// cache follower that waited on another request and then calls the backend
// itself. The server's deadline counts from when the request arrived, so the
// wait has already used part of it, even when the budget fits in WriteTimeout.
// The new deadline is now plus the budget. It is set only when that is later
// than start (when the handler began) plus WriteTimeout, so it never shortens
// a deadline: the server's own is at most start plus WriteTimeout, and if
// extendWriteDeadline moved it, that was to an earlier now plus this budget.
func (g *Gateway) restartWriteDeadline(w http.ResponseWriter, r *http.Request, b *Backend, mreq *mcp.Request, start time.Time) {
	srv, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	if srv == nil || srv.WriteTimeout <= 0 {
		return
	}
	if d := time.Now().Add(g.replyBudget(b, mreq)); d.After(start.Add(srv.WriteTimeout)) {
		_ = http.NewResponseController(w).SetWriteDeadline(d)
	}
}

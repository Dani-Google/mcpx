package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/auth"
	"github.com/rohitgollarahalli/mcpx/internal/httperr"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

// readRequestBody reads the whole request body, which may be up to limit bytes
// long (a body of exactly limit bytes is allowed). tooBig is true when it is
// longer than limit: a declared Content-Length over the limit
// is refused without reading anything, and a body with no length stops at
// limit+1 bytes (http.MaxBytesReader). Nothing of an oversized body is returned.
func readRequestBody(w http.ResponseWriter, r *http.Request, limit int64) (body []byte, tooBig bool, err error) {
	if r.ContentLength > limit {
		return nil, true, nil
	}
	if r.Body == nil {
		return nil, false, nil
	}
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return nil, true, nil
	}
	return body, false, err
}

// LimitRequestBody enforces limits.max_request_bytes on every request that
// reaches it (in the gateway, every request to /mcp/), with policy and
// inspection on or off. It reads the body once, up to the limit, and hands the
// handlers behind it a bounded copy, so nothing behind it (the per-tool rate
// limiter, the gateway, the stdio and OpenAPI bridges) can be made to buffer
// more. Place it behind authentication and the global rate limiter and in
// front of the per-tool rate limiter. Request bodies are never decompressed
// by the gateway, so the limit counts the bytes on the wire.
func (g *Gateway) LimitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		body, tooBig, err := readRequestBody(w, r, g.limits.MaxRequestBytes)
		if tooBig {
			name := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/", 2)[0]
			if _, ok := g.servers[name]; !ok {
				name = "" // never log a client-chosen name
			}
			g.refuseTooLarge(w, r, name, start)
			return
		}
		if err != nil {
			// The client went away or sent a broken body part-way. Never hand
			// a half-read body to the handlers behind.
			httperr.Write(w, http.StatusBadRequest, httperr.CodeBadRequest, "failed to read request body")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r)
	})
}

// refuseTooLarge answers 413 with a JSON-RPC error and writes the audit entry.
// The body was not read, so the request id is unknown and the error carries a
// null id. The connection is closed so the client cannot keep streaming.
func (g *Gateway) refuseTooLarge(w http.ResponseWriter, r *http.Request, server string, start time.Time) {
	reason := fmt.Sprintf("%s: request body is larger than limits.max_request_bytes (%d bytes)", policy.CodeRequestTooLarge, g.limits.MaxRequestBytes)
	g.audit.Log(audit.Entry{
		Timestamp:  time.Now().UTC(),
		Server:     server,
		Client:     auth.ClientFrom(r.Context()),
		ClientIP:   g.clients.IP(r),
		Allowed:    false,
		Reason:     reason,
		StatusCode: http.StatusRequestEntityTooLarge,
		DurationMs: time.Since(start).Milliseconds(),
	})
	w.Header().Set("Connection", "close")
	writeRawRPCError(w, http.StatusRequestEntityTooLarge, nil, -32600, reason)
}

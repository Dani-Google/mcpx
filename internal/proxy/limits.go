package proxy

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// errOverLimit ends a reply body that grew past a limit after its headers
// were sent. The client cannot be given a JSON-RPC error any more, so the
// connection is cut and the audit entry records why.
var errOverLimit = errors.New("backend reply over the size limit")

// limitResponse applies limits.max_response_bytes, limits.max_tools_list_bytes
// and limits.max_sse_event_bytes to a reply that is not already bounded by
// tools/list inspection.
//
//   - A body whose Content-Length is over the limit is replaced by a JSON-RPC
//     error (502 for a 2xx reply) before any of it is sent.
//   - A body of unknown length is cut off once it passes the limit.
//   - An event stream is not capped as a whole, only each event.
//
// Sizes are counted on the bytes the client receives. The director drops the
// client's Accept-Encoding so Go's transport asks for gzip itself and decodes
// it, which keeps the count on decoded bytes. A reply that still carries a
// Content-Encoding (the backend compressed without being asked) cannot be
// measured and is refused.
func (g *Gateway) limitResponse(resp *http.Response, info *reqInfo) error {
	if enc := unsupportedEncoding(resp.Header); enc != "" {
		reason := "backend sent Content-Encoding " + enc + " that was not requested, so its size cannot be limited"
		g.recordBackendFailure(info.server)
		return blockReply(resp, info, "reply blocked: "+reason, "reply blocked: "+reason)
	}
	onHit := func() { g.recordBackendFailure(info.server) }
	if isEventStream(resp.Header.Get("Content-Type")) {
		resp.Body = &sseCapBody{rc: resp.Body, limit: g.limits.MaxSSEEventBytes, info: info, onHit: onHit}
		return nil
	}
	limit, name := g.limits.MaxResponseBytes, "limits.max_response_bytes"
	if info.method == mcp.MethodToolsList {
		limit, name = g.limits.MaxToolsListBytes, "limits.max_tools_list_bytes"
	}
	if resp.ContentLength > limit {
		reason := fmt.Sprintf("backend reply of %d bytes is over %s (%d)", resp.ContentLength, name, limit)
		g.recordBackendFailure(info.server)
		return blockReply(resp, info, "reply blocked: "+reason, "reply blocked: "+reason)
	}
	resp.Body = &capBody{rc: resp.Body, limit: limit, name: name, info: info, onHit: onHit}
	return nil
}

// capBody passes at most limit bytes of a reply body.
type capBody struct {
	rc    io.ReadCloser
	n     int64
	limit int64
	name  string
	info  *reqInfo
	hit   bool
	onHit func() // counts the breach against the backend's circuit breaker
}

func (c *capBody) Read(p []byte) (int, error) {
	if c.hit {
		return 0, errOverLimit
	}
	n, err := c.rc.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		n -= int(c.n - c.limit)
		c.hit = true
		c.onHit()
		c.info.blockReason = fmt.Sprintf("reply cut off: backend reply is over %s (%d)", c.name, c.limit)
		return n, errOverLimit
	}
	return n, err
}

func (c *capBody) Close() error { return c.rc.Close() }

// sseCapBody passes an event stream through and fails once one event (the
// bytes since the last blank line, terminators included) is over limit. The
// bytes of that event before the limit are already sent; a client discards
// an event that never ends.
type sseCapBody struct {
	rc      io.ReadCloser
	limit   int64
	info    *reqInfo
	event   int64 // bytes of the current event
	lineLen int64 // bytes of the current line, without its terminator
	prevCR  bool
	hit     bool
	onHit   func()
}

func (s *sseCapBody) Read(p []byte) (int, error) {
	if s.hit {
		return 0, errOverLimit
	}
	n, err := s.rc.Read(p)
	for i := 0; i < n; i++ {
		b := p[i]
		// The byte counts toward the event, terminators included, before
		// a blank line ends the event.
		s.event++
		if s.event > s.limit {
			s.hit = true
			s.onHit()
			s.info.blockReason = fmt.Sprintf("stream cut off: an event is over limits.max_sse_event_bytes (%d)", s.limit)
			return i, errOverLimit
		}
		switch {
		case b == '\n' && s.prevCR:
			// second half of CRLF, the line already ended at the CR
			s.prevCR = false
		case b == '\r' || b == '\n':
			s.prevCR = b == '\r'
			if s.lineLen == 0 {
				s.event = 0 // blank line: the event is complete
			}
			s.lineLen = 0
		default:
			s.prevCR = false
			s.lineLen++
		}
	}
	return n, err
}

func (s *sseCapBody) Close() error { return s.rc.Close() }

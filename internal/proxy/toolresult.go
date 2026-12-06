package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/scan"
)

// Tool result inspection (inspection.tool_results). A tools/call result is
// text the model reads, so it is the usual path for indirect prompt injection.
// With the mode on, every reply to a tools/call is scanned with the tool
// definition rules that make sense for results (scan.AnalyzeResult).
//
//   - warn: findings are audit-logged (rule ids and locations, never the
//     matched text) and the reply is forwarded unchanged.
//   - enforce: a reply with findings, or one the gateway cannot read, is
//     replaced by a JSON-RPC error.
//
// A JSON reply is read whole (up to inspection.max_result_scan_bytes). An SSE
// reply is scanned event by event as it streams, so progress events are not
// held back. This is a best-effort filter, not a guarantee.

const (
	resultsWarn    = "warn"
	resultsEnforce = "enforce"
)

// resultCheck is the outcome of scanning one JSON-RPC reply.
type resultCheck struct {
	findings []scan.Finding
	cannot   string // why the reply could not be inspected, or ""
}

// checkResult scans one JSON-RPC response (a result or an error) for text
// that steers the model. The message must be exactly one response object with
// no duplicate or case-variant keys and valid UTF-8, so what is scanned is
// what a client reads.
func (g *Gateway) checkResult(server, tool string, msg []byte) resultCheck {
	rep, err := parseReply(msg)
	if err != nil {
		return resultCheck{cannot: err.Error()}
	}
	var rc resultCheck
	var found bool
	for _, raw := range []json.RawMessage{rep.Result, rep.Error} {
		if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
			continue
		}
		found = true
		rc.findings = append(rc.findings, scan.AnalyzeResult(server, tool, raw)...)
	}
	if !found {
		return resultCheck{cannot: "reply has neither a result nor an error"}
	}
	return rc
}

// checkText scans a reply that is not a JSON-RPC response, such as the body
// of an HTTP error, as plain text.
func (g *Gateway) checkText(server, tool string, body []byte) resultCheck {
	raw, err := json.Marshal(strings.ToValidUTF8(string(body), "�"))
	if err != nil {
		return resultCheck{cannot: err.Error()}
	}
	return resultCheck{findings: scan.AnalyzeResult(server, tool, raw)}
}

// ruleList returns the distinct rule ids of the findings, sorted.
func ruleList(fs []scan.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			out = append(out, f.RuleID)
		}
	}
	sort.Strings(out)
	return out
}

// ruleFindings turns rule ids back into findings so ruleList can merge them
// with new ones (a stream may flag several events).
func ruleFindings(ids []string) []scan.Finding {
	var out []scan.Finding
	for _, id := range ids {
		out = append(out, scan.Finding{RuleID: id})
	}
	return out
}

// describe renders findings for the audit log: rule id, name and location,
// never the matched text, which may be sensitive.
func describe(fs []scan.Finding) string {
	const max = 5
	var parts []string
	for i, f := range fs {
		if i == max {
			parts = append(parts, fmt.Sprintf("and %d more", len(fs)-max))
			break
		}
		loc := f.Location
		if loc == "" {
			loc = "(body)"
		}
		// The location holds keys from the reply: keep it short and printable.
		loc = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return '?'
			}
			return r
		}, loc)
		if len(loc) > 80 {
			loc = strings.ToValidUTF8(loc[:80], "") + "..."
		}
		parts = append(parts, fmt.Sprintf("%s %s at %s", f.RuleID, f.Rule, loc))
	}
	return strings.Join(parts, "; ")
}

// resultVerdict records rc on info and says whether the reply must be
// blocked. When it must, auditReason and clientMsg describe why.
func (g *Gateway) resultVerdict(info *reqInfo, rc resultCheck) (block bool, auditReason, clientMsg string) {
	enforce := g.results == resultsEnforce
	if rc.cannot != "" {
		if enforce {
			return true, "tool result blocked, reply cannot be inspected: " + rc.cannot,
				"tool result could not be inspected and was blocked: " + rc.cannot
		}
		info.resultNote = "tool result not inspected: " + rc.cannot
		return false, "", ""
	}
	if len(rc.findings) == 0 {
		return false, "", ""
	}
	info.findings = ruleList(append(ruleFindings(info.findings), rc.findings...))
	d := describe(rc.findings)
	if enforce {
		return true, "tool result blocked by inspection.tool_results: enforce: " + d,
			"tool result blocked by the gateway (" + strings.Join(info.findings, ", ") + "): it contains hidden text or instructions to the model"
	}
	info.resultNote = "tool result flagged (warn): " + d
	return false, "", ""
}

// inspectToolResult is the ModifyResponse step for a tools/call reply while
// inspection.tool_results is on. limitResponse has already wrapped the body in
// the size caps.
func (g *Gateway) inspectToolResult(resp *http.Response, info *reqInfo) error {
	if isEventStream(resp.Header.Get("Content-Type")) {
		// A replaced event changes the length, so the backend's
		// Content-Length no longer describes the body.
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		resp.Body = &sseResultBody{g: g, rc: resp.Body, info: info}
		return nil
	}
	enforce := g.results == resultsEnforce
	var timedOut atomic.Bool
	orig := resp.Body
	timer := time.AfterFunc(g.inspectTimeout, func() {
		timedOut.Store(true)
		orig.Close() // unblocks a pending Read
	})
	defer timer.Stop()

	body, err := io.ReadAll(io.LimitReader(orig, g.resultCap+1))
	if err != nil {
		reason := "reading the tool result failed: " + err.Error()
		if timedOut.Load() {
			reason = "timed out waiting for the tool result (inspection.tools_list_timeout)"
		}
		if !enforce {
			// Warn never blocks: pass on what arrived, then the failure.
			info.resultNote = "tool result not inspected: " + reason
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(body), errReader{err}), orig}
			return nil
		}
		return blockReply(resp, info, "tool result blocked, reply cannot be inspected: "+reason,
			"tool result could not be inspected and was blocked: "+reason)
	}
	if int64(len(body)) > g.resultCap {
		reason := fmt.Sprintf("reply is over inspection.max_result_scan_bytes (%d)", g.resultCap)
		if enforce {
			return blockReply(resp, info, "tool result blocked, reply cannot be inspected: "+reason,
				"tool result could not be inspected and was blocked: "+reason)
		}
		info.resultNote = "tool result not inspected: " + reason
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), orig), orig}
		return nil
	}
	orig.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if len(bytes.TrimSpace(body)) == 0 {
		return nil // a 202 for a notification, or an empty error body
	}
	if enc := unsupportedEncoding(resp.Header); enc != "" {
		return g.blockResult(resp, info, resultCheck{cannot: "backend sent Content-Encoding " + enc})
	}
	rc := g.checkResult(info.server, info.tool, body)
	if rc.cannot != "" && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		// An HTTP error with a body that is not JSON-RPC: scan it as text.
		rc = g.checkText(info.server, info.tool, body)
	}
	return g.blockResult(resp, info, rc)
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// blockResult applies the verdict for rc to resp.
func (g *Gateway) blockResult(resp *http.Response, info *reqInfo, rc resultCheck) error {
	if block, auditReason, clientMsg := g.resultVerdict(info, rc); block {
		return blockReply(resp, info, auditReason, clientMsg)
	}
	return nil
}

// errorEvent is an SSE event carrying a gateway-made JSON-RPC error.
func errorEvent(id json.RawMessage, msg string) []byte {
	b, err := json.Marshal(mcp.NewRawErrorResponse(id, -32000, msg))
	if err != nil {
		b = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"tool result blocked by the gateway"}}`)
	}
	return append(append([]byte("event: message\ndata: "), b...), '\n', '\n')
}

var errNotJSONRPC = errors.New("event data is not a single JSON-RPC message")

// sseResultBody scans an event stream as it passes. Complete events are
// buffered one at a time (up to the scan cap), checked, and either forwarded
// byte for byte or, in enforce mode, replaced by an error event. Only events
// that hold a JSON-RPC result or error are scanned; notifications, comments
// and priming events pass.
type sseResultBody struct {
	g    *Gateway
	rc   io.ReadCloser
	info *reqInfo

	buf    []byte // read buffer, reused
	out    []byte // bytes ready for the reader
	err    error  // read error to report once out is drained
	raw    []byte // raw bytes of the current event
	line   []byte // current line, without terminator
	data   []string
	hasDat bool
	prevCR bool
	over   bool // current event passed the scan cap
	began  bool // the first line has been read (a leading BOM is dropped there)
}

func (s *sseResultBody) Read(p []byte) (int, error) {
	for len(s.out) == 0 && s.err == nil {
		if s.buf == nil {
			s.buf = make([]byte, 4096)
		}
		n, err := s.rc.Read(s.buf)
		for _, b := range s.buf[:n] {
			s.feed(b)
		}
		if err != nil {
			if err == io.EOF {
				s.finishEvent() // an event the stream ended inside is still scanned
			}
			s.err = err
		}
	}
	if len(s.out) > 0 {
		n := copy(p, s.out)
		s.out = s.out[n:]
		return n, nil
	}
	return 0, s.err
}

func (s *sseResultBody) Close() error { return s.rc.Close() }

// feed takes one byte of the stream.
func (s *sseResultBody) feed(b byte) {
	if s.over {
		// Past the cap: the event was already forwarded or replaced; only
		// the end of the event is looked for.
		s.trackLine(b, func(line []byte) bool { return len(line) == 0 }, func() { s.over = false })
		if s.g.results == resultsWarn {
			s.out = append(s.out, b)
		}
		return
	}
	s.raw = append(s.raw, b)
	s.trackLine(b, nil, nil)
	if int64(len(s.raw)) > s.g.resultCap {
		s.tooBig()
	}
}

// trackLine splits the stream into lines (LF, CR and CRLF end a line, as
// sseCapBody and the SSE rules do). On a complete line it calls end when
// given, else handles the field; blank is true for an event end.
func (s *sseResultBody) trackLine(b byte, isBlank func([]byte) bool, onBlank func()) {
	switch {
	case b == '\n' && s.prevCR:
		s.prevCR = false
		return
	case b == '\r' || b == '\n':
		s.prevCR = b == '\r'
		line := s.firstLine(s.line)
		s.line = nil
		if isBlank != nil {
			if isBlank(line) {
				onBlank()
			}
			return
		}
		if len(line) == 0 {
			s.finishEvent()
			return
		}
		s.field(line)
	default:
		s.prevCR = false
		s.line = append(s.line, b)
	}
}

// firstLine drops a byte order mark at the start of the stream, which an SSE
// client strips before it reads the first field.
func (s *sseResultBody) firstLine(line []byte) []byte {
	if !s.began {
		s.began = true
		return bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
	}
	return line
}

// field records the data of one complete line.
func (s *sseResultBody) field(line []byte) {
	if len(line) == 0 || line[0] == ':' {
		return
	}
	name, value, _ := strings.Cut(string(line), ":")
	if name != "data" {
		return
	}
	s.data = append(s.data, strings.TrimPrefix(value, " "))
	s.hasDat = true
}

// tooBig handles an event that has outgrown the scan cap.
func (s *sseResultBody) tooBig() {
	reason := fmt.Sprintf("event is over inspection.max_result_scan_bytes (%d)", s.g.resultCap)
	if s.g.results == resultsEnforce {
		_, ar, cm := s.g.resultVerdict(s.info, resultCheck{cannot: reason})
		s.info.blockReason = ar
		s.out = append(s.out, errorEvent(s.info.id, cm)...)
	} else {
		s.info.resultNote = "tool result not inspected: " + reason
		s.out = append(s.out, s.raw...)
	}
	s.reset()
	s.over = true
}

func (s *sseResultBody) reset() {
	s.raw, s.data, s.hasDat, s.line = nil, nil, false, nil
}

// finishEvent checks the buffered event and queues it or its replacement.
func (s *sseResultBody) finishEvent() {
	defer s.reset()
	if len(s.line) > 0 {
		s.field(s.firstLine(s.line))
	}
	if len(s.raw) == 0 {
		return
	}
	if !s.hasDat {
		s.out = append(s.out, s.raw...)
		return
	}
	msg := bytes.TrimSpace([]byte(strings.Join(s.data, "\n")))
	rc, relevant := s.classify(msg)
	if !relevant {
		s.out = append(s.out, s.raw...)
		return
	}
	if block, ar, cm := s.g.resultVerdict(s.info, rc); block {
		s.info.blockReason = ar
		s.out = append(s.out, errorEvent(s.info.id, cm)...)
		return
	}
	s.out = append(s.out, s.raw...)
}

// classify scans an event's data. relevant is false for data that needs no
// scan: empty (priming), or a request or notification from the server.
func (s *sseResultBody) classify(msg []byte) (rc resultCheck, relevant bool) {
	if len(msg) == 0 {
		return rc, false
	}
	if msg[0] != '{' || !utf8.Valid(msg) {
		return resultCheck{cannot: errNotJSONRPC.Error()}, true
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(msg, &probe) != nil {
		return resultCheck{cannot: "event data is not valid JSON"}, true
	}
	if _, ok := probe["method"]; ok {
		if _, hasRes := probe["result"]; !hasRes {
			if _, hasErr := probe["error"]; !hasErr {
				return rc, false // notification or server request
			}
		}
	}
	return s.g.checkResult(s.info.server, s.info.tool, msg), true
}

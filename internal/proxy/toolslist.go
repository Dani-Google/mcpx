package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// defaultToolsListTimeout bounds reading a tools/list reply under inspection
// (inspection.tools_list_timeout overrides it).
const defaultToolsListTimeout = 30 * time.Second

// inspectToolsListResponse is the ModifyResponse step for a tools/list reply
// while inspection is on. The reply is forwarded only if the gateway can read
// it as exactly one JSON-RPC response, and what the client receives is always
// re-encoded from what the gateway parsed and filtered, never the backend's
// original bytes. Anything else is blocked (fail closed).
//
// We ask the backend for identity-encoded JSON, but a backend may answer with
// SSE (which Streamable HTTP allows), with a Content-Encoding, or with an
// error status. SSE is parsed as it arrives and reading stops at the first
// response matching the request id, so a server that keeps the stream open
// cannot hold the request. Reading is bounded by size and by a deadline.
func (g *Gateway) inspectToolsListResponse(resp *http.Response, info *reqInfo) error {
	// The callback runs on its own goroutine and must not touch resp, whose
	// Body this function replaces: it closes the original body it was given.
	var timedOut atomic.Bool
	origBody := resp.Body
	timer := time.AfterFunc(g.inspectTimeout, func() {
		timedOut.Store(true)
		origBody.Close() // unblocks a pending Read
	})
	defer timer.Stop()
	block := func(reason string) error {
		return g.blockToolsList(resp, info, reason)
	}
	// blockErr blocks for err; a failed read after the deadline fired is a
	// timeout, anything else is reported as it is.
	blockErr := func(err error) error {
		var re *readError
		if errors.As(err, &re) && timedOut.Load() {
			return block("timed out waiting for the tools/list reply (inspection.tools_list_timeout)")
		}
		return block(err.Error())
	}

	status := resp.StatusCode
	// A notification (no id) is answered 202 with no body; nothing to inspect.
	if status == http.StatusAccepted && len(bytes.TrimSpace(info.id)) == 0 {
		if b, err := io.ReadAll(io.LimitReader(resp.Body, 1)); err == nil && len(b) == 0 {
			resp.Body.Close()
			resp.Body = http.NoBody
			return nil
		}
	}
	if status != http.StatusOK && (status < 200 || status >= 300) {
		// A well-formed JSON-RPC error carries no tools, so it passes with the
		// backend's status and headers (401 challenge, 404 session expiry).
		if enc := unsupportedEncoding(resp.Header); enc == "" {
			if body, err := readCapped(resp.Body, g.limits.MaxToolsListBytes); err == nil {
				if out, ok := errorOnlyReply(body); ok {
					setJSONBody(resp, out)
					return nil
				}
			}
		}
		return block(fmt.Sprintf("backend answered tools/list with status %d", status))
	}
	if status != http.StatusOK {
		return block(fmt.Sprintf("backend answered tools/list with status %d", status))
	}
	if enc := unsupportedEncoding(resp.Header); enc != "" {
		return block("backend answered tools/list with Content-Encoding " + enc)
	}
	var body []byte
	var err error
	if isEventStream(resp.Header.Get("Content-Type")) {
		body, err = selectSSEResponse(resp.Body, info.id, g.limits.MaxToolsListBytes, g.limits.MaxSSEEventBytes)
		if err != nil {
			return blockErr(err)
		}
	} else {
		body, err = readCapped(resp.Body, g.limits.MaxToolsListBytes)
		if err != nil {
			return blockErr(err)
		}
	}
	resp.Body.Close()
	out, err := g.processToolsList(info.server, info.client, body, info.id, info.cursor)
	if err != nil {
		return block(err.Error())
	}
	setJSONBody(resp, out)
	return nil
}

var errEventTooLarge = errors.New("event larger than limits.max_sse_event_bytes")

var errTooLarge = errors.New("reply larger than limits.max_tools_list_bytes")

// readError marks a failure of the underlying read (as opposed to a problem
// with the content), such as the body being closed by the deadline.
type readError struct{ err error }

func (e *readError) Error() string { return "reading the tools/list reply failed: " + e.err.Error() }
func (e *readError) Unwrap() error { return e.err }

// readCapped reads a reply body of at most limit bytes.
func readCapped(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, &readError{err}
	}
	if int64(len(body)) > limit {
		return nil, errTooLarge
	}
	return body, nil
}

// setJSONBody makes out the reply body. Headers that describe the backend's
// original body are removed; the rest are kept.
func setJSONBody(resp *http.Response, out []byte) {
	resp.Body.Close()
	for _, h := range bodyHeaders {
		resp.Header.Del(h)
	}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.ContentLength = int64(len(out))
	resp.TransferEncoding = nil
	resp.Trailer = nil
	resp.Uncompressed = false
	resp.Body = io.NopCloser(bytes.NewReader(out))
}

// isEventStream reports whether a Content-Type value is text/event-stream,
// ignoring case and parameters.
func isEventStream(ct string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "text/event-stream")
}

// unsupportedEncoding returns the first Content-Encoding token that is not
// identity, across all header values and comma-separated tokens, or "".
func unsupportedEncoding(h http.Header) string {
	for _, v := range h.Values("Content-Encoding") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" && tok != "identity" {
				return tok
			}
		}
	}
	return ""
}

// bodyHeaders describe the backend's body, which a blocked reply replaces.
var bodyHeaders = []string{
	"Content-Length", "Content-Encoding", "Content-Type", "Content-Range",
	"Content-Md5", "Digest", "Etag", "Transfer-Encoding",
}

// blockToolsList replaces the body of an uninspectable tools/list reply with
// a JSON-RPC error and records the block for the audit entry handleMCP
// writes. A non-2xx reply keeps its status and headers (a 401 challenge, a
// 404 session expiry and a 429 back-off still work); a 2xx reply becomes 502.
// Backend headers other than those describing the old body are kept either
// way (Mcp-Session-Id and the like).
func (g *Gateway) blockToolsList(resp *http.Response, info *reqInfo, reason string) error {
	return blockReply(resp, info,
		"tools/list blocked, reply cannot be inspected: "+reason,
		"tools/list reply could not be inspected and was blocked: "+reason)
}

// blockReply replaces a backend reply with a JSON-RPC error. auditReason is
// recorded in the audit entry, clientMsg goes to the client.
func blockReply(resp *http.Response, info *reqInfo, auditReason, clientMsg string) error {
	if resp.Body != nil {
		resp.Body.Close()
	}
	status := resp.StatusCode
	if status >= 200 && status < 300 {
		status = http.StatusBadGateway
	}
	info.blockReason = auditReason

	body, err := json.Marshal(mcp.NewRawErrorResponse(info.id, -32000, clientMsg))
	if err != nil {
		return err
	}
	for _, h := range bodyHeaders {
		resp.Header.Del(h)
	}
	// A 2xx reply is rewritten into an error the backend never sent; headers
	// that set state or redirect the client do not belong on it.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		for _, h := range []string{"Set-Cookie", "Location", "Refresh", "Link"} {
			resp.Header.Del(h)
		}
	}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.StatusCode = status
	resp.Status = strconv.Itoa(status) + " " + http.StatusText(status)
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Trailer = nil
	resp.Uncompressed = false
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

// sseLines reads lines from an event stream. LF, CR and CRLF all end a line;
// a CR does not wait for a following LF, so a complete event is never held
// back by a server that keeps the stream open.
type sseLines struct {
	br       *bufio.Reader
	prevCR   bool
	consumed int // bytes taken from the stream by the parser, not read ahead
	first    bool
}

// next returns the next line, io.EOF at a clean end of stream, or an error if
// the stream ends inside a line.
func (l *sseLines) next() (string, error) {
	var sb []byte
	for {
		c, err := l.br.ReadByte()
		if err != nil {
			if err == io.EOF && len(sb) > 0 {
				return "", errors.New("stream ends inside a line")
			}
			if err != io.EOF {
				err = &readError{err}
			}
			return "", err
		}
		l.consumed++
		if c == '\n' && l.prevCR && len(sb) == 0 {
			l.prevCR = false
			continue
		}
		l.prevCR = false
		switch c {
		case '\n':
			return l.line(sb), nil
		case '\r':
			l.prevCR = true
			return l.line(sb), nil
		}
		sb = append(sb, c)
	}
}

// line returns sb as a string, dropping a byte order mark at the start of the
// stream (the SSE spec strips one U+FEFF there).
func (l *sseLines) line(sb []byte) string {
	if !l.first {
		l.first = true
		sb = bytes.TrimPrefix(sb, []byte("\xef\xbb\xbf"))
	}
	return string(sb)
}

// selectSSEResponse reads an event stream as it arrives (following the WHATWG
// SSE rules: comments, multi-line data) and returns the first JSON-RPC
// response whose id is id, without waiting for the stream to end.
// Notifications and server-to-client requests are skipped. It is an error if
// the stream ends or exceeds the size cap first, is malformed, or contains an
// event that is not a single JSON-RPC message.
func selectSSEResponse(r io.Reader, id json.RawMessage, limit, eventLimit int64) ([]byte, error) {
	if len(bytes.TrimSpace(id)) == 0 {
		return nil, errors.New("request has no id to match a response against")
	}
	// The reader is capped a little past the limit so a runaway stream ends;
	// the limit itself is enforced on the bytes the parser consumed.
	lines := &sseLines{br: bufio.NewReader(io.LimitReader(r, limit+16<<10))}
	var (
		data     []string
		hasData  bool
		evType   string
		hasEvent bool
		// eventStart is where the current event began in the stream.
		eventStart int
	)
	for {
		line, err := lines.next()
		if int64(lines.consumed) > limit {
			return nil, errTooLarge
		}
		if int64(lines.consumed-eventStart) > eventLimit {
			return nil, errEventTooLarge
		}
		if err == io.EOF {
			if hasData || hasEvent {
				return nil, errors.New("stream ends inside an event")
			}
			return nil, errors.New("no response matches the request id")
		}
		if err != nil {
			return nil, err
		}
		if line == "" {
			if hasData {
				if hasEvent && evType != "" && evType != "message" {
					return nil, fmt.Errorf("unexpected event type %q", evType)
				}
				match, err := matchSSEMessage(strings.Join(data, "\n"), id)
				if err != nil {
					return nil, err
				}
				if match != nil {
					return match, nil
				}
			}
			data, hasData, evType, hasEvent = nil, false, "", false
			eventStart = lines.consumed
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "data":
			data = append(data, value)
			hasData = true
		case "event":
			evType, hasEvent = value, true
		}
	}
}

// matchSSEMessage classifies one event's data. It returns the data when it is
// the JSON-RPC response for id, nil when it is a notification, a server
// request or a response to another id, and an error when it is not a single
// well-formed JSON-RPC message.
func matchSSEMessage(data string, id json.RawMessage) ([]byte, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return nil, nil
	}
	if data[0] != '{' {
		return nil, errors.New("event is not a single JSON-RPC message")
	}
	if !utf8.ValidString(data) {
		return nil, errors.New("event is not valid UTF-8")
	}
	if err := mcp.CheckExactKeys([]byte(data), "jsonrpc", "id", "method", "result", "error"); err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &m); err != nil {
		return nil, errors.New("event is not valid JSON")
	}
	_, hasMethod := m["method"]
	_, hasResult := m["result"]
	_, hasError := m["error"]
	switch {
	case hasMethod && (hasResult || hasError):
		return nil, errors.New("event is both a request and a response")
	case hasMethod:
		if idRaw, ok := m["id"]; ok && string(bytes.TrimSpace(idRaw)) != "null" {
			return nil, errors.New("server request inside tools/list stream is not supported while inspecting")
		}
		return nil, nil
	case !hasResult && !hasError:
		return nil, errors.New("event is not a JSON-RPC message")
	}
	if sameID(m["id"], id) {
		return []byte(data), nil
	}
	return nil, nil
}

// sameID compares two JSON-RPC ids by value without float64: strings after
// unescaping, numbers by exact decimal value (1 equals 1.0 and 1e0). A string
// never equals a number, and null or anything else never matches.
func sameID(a, b json.RawMessage) bool {
	a, b = bytes.TrimSpace(a), bytes.TrimSpace(b)
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	switch {
	case a[0] == '"' && b[0] == '"':
		var x, y string
		return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && x == y
	case a[0] == '"' || b[0] == '"':
		return false
	}
	x, ok1 := exactNumber(a)
	y, ok2 := exactNumber(b)
	return ok1 && ok2 && x.Cmp(y) == 0
}

// exactNumber parses a JSON number as an exact rational. Numbers that are
// long or have a large exponent are refused, which also bounds the work.
func exactNumber(raw []byte) (*big.Rat, bool) {
	if len(raw) > 64 || (raw[0] != '-' && (raw[0] < '0' || raw[0] > '9')) {
		return nil, false
	}
	if i := bytes.IndexAny(raw, "eE"); i >= 0 {
		exp, err := strconv.Atoi(strings.TrimPrefix(string(raw[i+1:]), "+"))
		if err != nil || exp > 400 || exp < -400 {
			return nil, false
		}
	}
	r, ok := new(big.Rat).SetString(string(raw))
	return r, ok
}

// rpcReply is how the gateway re-encodes a tools/list reply: only the four
// JSON-RPC fields it has parsed.
type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// parseReply parses body as exactly one JSON-RPC response object. Go decodes
// invalid UTF-8 to U+FFFD and keeps the last of duplicate keys while other
// parsers differ, so such bodies are rejected: the tool bytes forwarded must
// be the bytes pinned.
func parseReply(body []byte) (rpcReply, error) {
	var rep rpcReply
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return rep, errors.New("reply is not a single JSON-RPC response object")
	}
	if !utf8.Valid(trimmed) {
		return rep, errors.New("reply is not valid UTF-8")
	}
	if err := mcp.CheckNoDuplicateKeys(trimmed); err != nil {
		return rep, errors.New("reply has duplicate JSON object keys")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&rep); err != nil {
		return rep, errors.New("reply is not valid JSON-RPC: " + err.Error())
	}
	if _, err := dec.Token(); err != io.EOF {
		return rep, errors.New("reply has data after the JSON-RPC response")
	}
	if err := mcp.CheckExactKeys(trimmed, "jsonrpc", "id", "result", "error"); err != nil {
		return rep, errors.New("reply has duplicate or case-variant JSON-RPC keys")
	}
	if rep.JSONRPC == "" {
		rep.JSONRPC = "2.0"
	}
	return rep, nil
}

// errorOnlyReply returns the re-encoded reply when body is a well-formed
// single JSON-RPC error with no result, which carries no tools.
func errorOnlyReply(body []byte) ([]byte, bool) {
	rep, err := parseReply(body)
	if err != nil || len(rep.Error) == 0 || string(rep.Error) == "null" {
		return nil, false
	}
	if len(rep.Result) > 0 && string(rep.Result) != "null" {
		return nil, false
	}
	rep.Result = nil
	out, err := marshalCompact(rep)
	return out, err == nil
}

// processToolsList checks a tools/list reply and returns the body to send to
// the client. The body must be exactly one JSON-RPC response object; a batch,
// trailing data, case-variant or duplicate keys, a missing result or a
// malformed tools array is an error and the caller must block the reply. An
// error reply from the backend passes. Otherwise it drops tools whose schema
// mutated (enforce mode) and tools the policy forbids (when filtering is
// enabled), logs integrity violations to the audit trail, and returns a body
// re-encoded from the parsed values, so that nothing the gateway did not see
// reaches the client.
func (g *Gateway) processToolsList(server, client string, body []byte, wantID json.RawMessage, cursor string) ([]byte, error) {
	if int64(len(body)) > g.limits.MaxToolsListBytes {
		return nil, errTooLarge
	}
	rep, err := parseReply(body)
	if err != nil {
		return nil, err
	}
	// The reply must answer this request. A JSON-RPC error with a null or
	// missing id is how a backend reports a request it could not parse, so
	// that passes. The client always gets its own id back, spelled as sent.
	if len(bytes.TrimSpace(wantID)) > 0 {
		isError := len(rep.Error) > 0 && string(rep.Error) != "null"
		nullID := len(bytes.TrimSpace(rep.ID)) == 0 || string(bytes.TrimSpace(rep.ID)) == "null"
		switch {
		case isError && nullID:
		case sameID(rep.ID, wantID):
			rep.ID = wantID
		default:
			return nil, errors.New("reply id does not match the request id")
		}
	}
	if len(rep.Error) > 0 && string(rep.Error) != "null" {
		rep.Result = nil
		return marshalCompact(rep)
	}
	rep.Error = nil

	var result map[string]json.RawMessage
	if len(rep.Result) == 0 || json.Unmarshal(rep.Result, &result) != nil || result == nil {
		return nil, errors.New("reply has no result object")
	}
	var nextCursor string
	if raw, ok := result["nextCursor"]; ok {
		if t := bytes.TrimSpace(raw); string(t) != "null" && json.Unmarshal(raw, &nextCursor) != nil {
			nextCursor = integrity.InvalidCursor // not a string: the list is not known to be complete
		}
	}
	if err := mcp.CheckExactKeys(rep.Result, "tools", "nextCursor"); err != nil {
		return nil, errors.New("result has duplicate or case-variant tools or nextCursor keys")
	}
	rawTools, ok := result["tools"]
	if !ok || len(bytes.TrimSpace(rawTools)) == 0 || bytes.TrimSpace(rawTools)[0] != '[' {
		return nil, errors.New("result has no tools array")
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return nil, errors.New("result tools is not an array")
	}
	if int64(len(tools)) > g.limits.MaxToolsPerServer {
		return nil, fmt.Errorf("reply lists %d tools, more than limits.max_tools_per_server (%d)", len(tools), g.limits.MaxToolsPerServer)
	}
	for _, raw := range tools {
		if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
			return nil, errors.New("tools entry is not an object")
		}
		if err := mcp.CheckExactKeys(raw, "name"); err != nil {
			return nil, errors.New("tool has duplicate or case-variant name keys")
		}
	}

	// Schema-integrity pinning: detect mutated tools.
	drop := make(map[string]bool)
	if g.tools != nil && g.tools.Enabled() {
		enforce := g.tools.Mode() == integrity.ModeEnforce
		for _, v := range g.tools.CheckPage(server, tools, cursor, nextCursor) {
			g.audit.Log(audit.Entry{
				Timestamp: time.Now().UTC(),
				Server:    server,
				Method:    mcp.MethodToolsList,
				Tool:      v.Tool,
				Allowed:   !enforce,
				Reason:    "tool schema changed since pinned baseline (possible rug-pull/mutation)",
			})
			if enforce {
				drop[v.Tool] = true
			}
		}
	}

	kept := make([]json.RawMessage, 0, len(tools))
	for _, raw := range tools {
		name := mcp.ToolName(raw)
		if drop[name] {
			continue
		}
		if g.filter && !g.policy.ToolAllowed(server, client, name) {
			continue
		}
		kept = append(kept, raw)
	}
	newTools, err := marshalCompact(kept)
	if err != nil {
		return nil, err
	}
	result["tools"] = newTools
	if rep.Result, err = marshalCompact(result); err != nil {
		return nil, err
	}
	return marshalCompact(rep)
}

package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// protocolVersion is the MCP revision the scanner announces.
const protocolVersion = "2025-06-18"

// maxPages bounds tools/list pagination so a misbehaving server cannot keep
// the scanner busy forever.
const maxPages = 100

// Inventory is what a server advertised to the scanner.
type Inventory struct {
	ServerName   string            `json:"serverName,omitempty"`
	Version      string            `json:"serverVersion,omitempty"`
	Instructions string            `json:"instructions,omitempty"`
	Tools        []json.RawMessage `json:"-"`
}

// rpcFunc sends one JSON-RPC request and returns its result.
type rpcFunc func(ctx context.Context, method string, params any) (json.RawMessage, error)

// notifyFunc sends one JSON-RPC notification.
type notifyFunc func(ctx context.Context, method string) error

// Fetch connects to s, performs the MCP handshake, and lists its tools
// (following pagination). For stdio servers this starts the server process,
// exactly as an MCP client would, and stops it afterwards.
func Fetch(ctx context.Context, s Server, timeout time.Duration, clientVersion string) (*Inventory, error) {
	return FetchWithLimits(ctx, s, timeout, clientVersion, config.DefaultLimits())
}

// FetchWithLimits is Fetch with explicit size limits. A server that goes over
// one fails with an error that names the limit; the scan then counts it as
// not checked, never as clean.
func FetchWithLimits(ctx context.Context, s Server, timeout time.Duration, clientVersion string, lim config.Limits) (*Inventory, error) {
	return fetch(ctx, s, timeout, clientVersion, lim, nil)
}

// stderrTail keeps the last few lines a child server wrote to stderr, so a
// failed start can say why without the lines ever being printed.
type stderrTail struct {
	mu    sync.Mutex
	lines []string
}

const stderrTailLines = 3

// stderrTailRunes caps the "server said" text in an error.
const stderrTailRunes = 300

func (t *stderrTail) add(line string) {
	line = cleanLine(line)
	if line == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lines = append(t.lines, line)
	if len(t.lines) > stderrTailLines {
		t.lines = t.lines[1:]
	}
}

func (t *stderrTail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	joined := visible(strings.Join(t.lines, " | "))
	// When it does not fit, keep the end: the last line is the one that
	// usually says why the server died.
	if r := []rune(joined); len(r) > stderrTailRunes {
		return "…" + string(r[len(r)-stderrTailRunes:])
	}
	return joined
}

// stdoutNoise remembers the first non-JSON line a stdio server wrote to
// stdout, so a failed start can name it. The stdio client logs these lines as
// a warning, which the scan logger hides.
type stdoutNoise struct {
	mu    sync.Mutex
	first string
}

// maxNoiseBytes bounds how much of one stdout line is kept before cleaning.
const maxNoiseBytes = 4096

func (n *stdoutNoise) add(line string) {
	if len(line) > maxNoiseBytes {
		line = line[:maxNoiseBytes]
	}
	line = cleanLine(line)
	if line == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.first == "" {
		n.first = line
	}
}

func (n *stdoutNoise) String() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return clip(n.first, 200)
}

// cleanLine sanitises a line an untrusted server wrote, so it cannot repaint
// or forge report lines on the terminal or smuggle control bytes into JSON and
// SARIF output. It removes whole escape sequences, not just the ESC byte that
// starts them: CSI (ESC [ ... final byte 0x40-0x7E), OSC, DCS, SOS, PM and APC
// strings (ended by BEL, ESC \ or the C1 ST), other ESC sequences, and the C1
// controls. Tab and line breaks (CR, LF, VT, FF, NEL, U+2028, U+2029) become
// a space; other control characters are dropped. Valid UTF-8 text is left as is; invalid bytes become U+FFFD.
// Bidi and zero-width characters survive here; visible escapes them.
func cleanLine(s string) string {
	rs := []rune(s)
	var b strings.Builder
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case r == 0x1b:
			i = skipEscape(rs, i)
		case r == 0x9b: // C1 CSI
			i = skipCSI(rs, i+1)
		case r == 0x90 || r == 0x98 || r == 0x9d || r == 0x9e || r == 0x9f: // C1 DCS, SOS, OSC, PM, APC
			i = skipString(rs, i+1)
		case r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r' || r == 0x85 || r == 0x2028 || r == 0x2029:
			b.WriteByte(' ')
			i++
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			i++
		default:
			b.WriteRune(r)
			i++
		}
	}
	return strings.TrimSpace(b.String())
}

// skipEscape returns the index after the escape sequence that starts at rs[i]
// (an ESC). A lone or malformed ESC consumes only itself.
func skipEscape(rs []rune, i int) int {
	i++
	if i >= len(rs) {
		return i
	}
	switch c := rs[i]; {
	case c == '[':
		return skipCSI(rs, i+1)
	case c == ']' || c == 'P' || c == 'X' || c == '^' || c == '_':
		return skipString(rs, i+1)
	case c >= 0x20 && c <= 0x2f: // intermediates, then one final byte (ESC ( B)
		for i < len(rs) && rs[i] >= 0x20 && rs[i] <= 0x2f {
			i++
		}
		if i < len(rs) && rs[i] >= 0x30 && rs[i] <= 0x7e {
			i++
		}
		return i
	case c >= 0x30 && c <= 0x7e: // two-character escape (ESC 7, ESC c)
		return i + 1
	}
	return i // not a sequence: drop only the ESC
}

// skipCSI skips parameter bytes 0x30-0x3f, intermediates 0x20-0x2f and the
// final byte 0x40-0x7e. A byte outside those ends the sequence unconsumed.
func skipCSI(rs []rune, i int) int {
	for i < len(rs) && rs[i] >= 0x30 && rs[i] <= 0x3f {
		i++
	}
	for i < len(rs) && rs[i] >= 0x20 && rs[i] <= 0x2f {
		i++
	}
	if i < len(rs) && rs[i] >= 0x40 && rs[i] <= 0x7e {
		i++
	}
	return i
}

// skipString skips a control string up to and including its terminator (BEL,
// ESC \ or C1 ST). Unterminated, it runs to the end of the line.
func skipString(rs []rune, i int) int {
	for i < len(rs) {
		switch {
		case rs[i] == 0x07 || rs[i] == 0x9c:
			return i + 1
		case rs[i] == 0x1b && i+1 < len(rs) && rs[i+1] == '\\':
			return i + 2
		}
		i++
	}
	return i
}

// childLine formats one child stderr line for -v output, or returns "" if
// nothing is left after cleaning. It escapes invisible characters the same way
// the error tail does.
func childLine(name, line string) string {
	line = visible(cleanLine(line))
	name = visible(cleanLine(name))
	if line == "" {
		return ""
	}
	return fmt.Sprintf("[%s] %s", name, line)
}

// noiseLine formats one non-JSON stdout line for -v output, or returns "" if
// nothing is left after cleaning. Same sanitizing as childLine.
func noiseLine(name, line string) string {
	if len(line) > maxNoiseBytes {
		line = line[:maxNoiseBytes]
	}
	line = clip(cleanLine(line), 300)
	if line == "" {
		return ""
	}
	return fmt.Sprintf("[%s] non-JSON on stdout: %s", visible(cleanLine(name)), line)
}

// quietLogger shows only errors from the stdio client. The gateway's INFO
// lines ("stdio backend started") mean nothing in a scan, and a WARN such as
// "backend exited" only repeats the failure the report already shows.
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

// fetch is FetchWithLimits plus an optional writer that receives each line a
// stdio server writes to stderr, prefixed with the server name. Without it
// those lines are only kept (last few) to explain a failure.
func fetch(ctx context.Context, s Server, timeout time.Duration, clientVersion string, lim config.Limits, childStderr io.Writer) (inv *Inventory, err error) {
	switch s.Transport {
	case "stdio":
		tail := &stderrTail{}
		noise := &stdoutNoise{}
		c := stdio.NewClient(s.Name, stdio.Config{
			Command:        s.Command,
			Args:           s.Args,
			Env:            s.Env,
			CleanEnv:       s.CleanEnv,
			EnvAllow:       s.EnvAllow,
			Dir:            s.Dir,
			RequestTimeout: timeout,
			MaxLineBytes:   int(max(lim.MaxResponseBytes, lim.MaxToolsListBytes)),
			LimitName:      "limits.max_response_bytes or limits.max_tools_list_bytes",
			Logger:         quietLogger(),
			OnInvalidJSON: func(line string) {
				noise.add(line)
				if childStderr != nil {
					if out := noiseLine(s.Name, line); out != "" {
						fmt.Fprintln(childStderr, s.redactError(out))
					}
				}
			},
			OnStderr: func(line string) {
				tail.add(line)
				if childStderr != nil {
					if out := childLine(s.Name, line); out != "" {
						fmt.Fprintln(childStderr, s.redactError(out))
					}
				}
			},
		})
		defer func() {
			_ = c.Close()
			if err != nil {
				if n := noise.String(); n != "" {
					err = fmt.Errorf("%w (server wrote non-JSON to stdout: %s)", err, n)
				}
				if t := tail.String(); t != "" {
					err = fmt.Errorf("%w (server said: %s)", err, t)
				}
			}
		}()
		var seq int
		call := func(ctx context.Context, method string, params any) (json.RawMessage, error) {
			seq++
			body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": seq, "method": method, "params": params})
			if err != nil {
				return nil, err
			}
			resp, err := c.Call(ctx, body)
			if err != nil {
				return nil, err
			}
			return decodeResult(resp)
		}
		notify := func(_ context.Context, method string) error {
			return c.Notify([]byte(`{"jsonrpc":"2.0","method":"` + method + `"}`))
		}
		return handshakeAndList(ctx, call, notify, clientVersion, lim)
	case "http":
		h := &httpSession{url: s.URL, headers: s.Headers, client: &http.Client{Timeout: timeout}, lim: lim}
		defer h.close()
		return handshakeAndList(ctx, h.call, h.notify, clientVersion, lim)
	default:
		return nil, fmt.Errorf("unsupported transport %q", s.Transport)
	}
}

func handshakeAndList(ctx context.Context, call rpcFunc, notify notifyFunc, clientVersion string, lim config.Limits) (*Inventory, error) {
	initRes, err := call(ctx, mcp.MethodInitialize, map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcpx-scan", "version": clientVersion},
	})
	if err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	var init struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Instructions string `json:"instructions"`
	}
	_ = json.Unmarshal(initRes, &init)
	inv := &Inventory{ServerName: init.ServerInfo.Name, Version: init.ServerInfo.Version, Instructions: init.Instructions}

	if err := notify(ctx, mcp.MethodInitialized); err != nil {
		return nil, fmt.Errorf("initialized notification: %w", err)
	}

	cursor := ""
	for page := 0; page < maxPages; page++ {
		var params any = map[string]any{}
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		res, err := call(ctx, mcp.MethodToolsList, params)
		if err != nil {
			return inv, fmt.Errorf("tools/list: %w", err)
		}
		list, err := mcp.ParseToolsListResult(res)
		if err != nil {
			return inv, fmt.Errorf("tools/list: %w", err)
		}
		inv.Tools = append(inv.Tools, list.Tools...)
		if int64(len(inv.Tools)) > lim.MaxToolsPerServer {
			return inv, fmt.Errorf("tools/list: server lists more than limits.max_tools_per_server (%d) tools", lim.MaxToolsPerServer)
		}
		if list.NextCursor == "" || list.NextCursor == cursor {
			break
		}
		cursor = list.NextCursor
	}
	return inv, nil
}

// decodeResult unwraps a JSON-RPC response into its result or error.
func decodeResult(data []byte) (json.RawMessage, error) {
	var resp mcp.Response
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC response: %w", err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("server error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	return resp.Result, nil
}

// httpSession speaks the MCP Streamable HTTP transport: JSON-RPC over POST,
// with replies as plain JSON or as a text/event-stream.
type httpSession struct {
	url       string
	headers   map[string]string
	client    *http.Client
	sessionID string
	version   string
	seq       int
	lim       config.Limits
}

func (h *httpSession) newRequest(ctx context.Context, method string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, h.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range h.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if h.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", h.sessionID)
	}
	if h.version != "" {
		req.Header.Set("MCP-Protocol-Version", h.version)
	}
	return req, nil
}

func (h *httpSession) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	h.seq++
	id := h.seq
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := h.newRequest(ctx, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("HTTP %d: server requires authentication (add headers to its config)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.sessionID = sid
	}

	limit, name := h.lim.MaxResponseBytes, "limits.max_response_bytes"
	if method == mcp.MethodToolsList {
		limit, name = h.lim.MaxToolsListBytes, "limits.max_tools_list_bytes"
	}
	var msg []byte
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		msg, err = readSSEResponse(resp.Body, id, limit, h.lim.MaxSSEEventBytes)
	} else {
		msg, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err == nil && int64(len(msg)) > limit {
			err = fmt.Errorf("reply is over %s (%d bytes)", name, limit)
		}
	}
	if err != nil {
		return nil, err
	}
	res, err := decodeResult(msg)
	if err != nil {
		return nil, err
	}
	if method == mcp.MethodInitialize {
		var init struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(res, &init)
		h.version = init.ProtocolVersion
	}
	return res, nil
}

func (h *httpSession) notify(ctx context.Context, method string) error {
	req, err := h.newRequest(ctx, http.MethodPost, []byte(`{"jsonrpc":"2.0","method":"`+method+`"}`))
	if err != nil {
		return err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, h.lim.MaxResponseBytes))
	resp.Body.Close()
	return nil
}

// close ends the server-side session, if one was created. Best effort.
func (h *httpSession) close() {
	if h.sessionID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := h.newRequest(ctx, http.MethodDelete, nil)
	if err != nil {
		return
	}
	if resp, err := h.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// readSSEResponse reads server-sent events until it finds the JSON-RPC
// response whose id matches want. Notifications and server requests that
// arrive first on the stream are skipped.
func readSSEResponse(r io.Reader, want int, limit, eventLimit int64) ([]byte, error) {
	cr := &countingReader{r: io.LimitReader(r, limit+1)}
	sc := bufio.NewScanner(cr)
	// A line cannot be longer than the event it belongs to.
	sc.Buffer(make([]byte, 0, min(64*1024, eventLimit)), int(eventLimit)+1)
	var data strings.Builder
	flush := func() []byte {
		defer data.Reset()
		if data.Len() == 0 {
			return nil
		}
		raw := []byte(data.String())
		var m struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(raw, &m) != nil || (m.Result == nil && m.Error == nil) {
			return nil
		}
		if strings.Trim(string(m.ID), `"`) != fmt.Sprint(want) {
			return nil
		}
		return raw
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if msg := flush(); msg != nil {
				return msg, nil
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(v, " "))
			if int64(data.Len()) > eventLimit {
				return nil, fmt.Errorf("an event is over limits.max_sse_event_bytes (%d bytes)", eventLimit)
			}
		}
	}
	if msg := flush(); msg != nil {
		return msg, nil
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("an event is over limits.max_sse_event_bytes (%d bytes)", eventLimit)
		}
		return nil, err
	}
	if cr.n > limit {
		return nil, fmt.Errorf("event stream is over the reply size limit (%d bytes) without a response", limit)
	}
	return nil, errors.New("event stream ended without a response")
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

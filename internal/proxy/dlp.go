package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/audit"
	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/dlp"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

// dlpGate holds the compiled inspection.dlp settings.
type dlpGate struct {
	sc      *dlp.Scanner
	args    string // off | warn | block
	results string // off | warn | redact | block
	allow   map[string]bool
}

func newDLPGate(c *config.DLPConfig) (*dlpGate, error) {
	if !c.Active() {
		return nil, nil
	}
	sc, err := c.Scanner()
	if err != nil {
		return nil, fmt.Errorf("inspection.dlp: %w", err)
	}
	g := &dlpGate{sc: sc, args: orOff(c.Arguments), results: orOff(c.Results), allow: map[string]bool{}}
	for _, t := range c.AllowTools {
		g.allow[t] = true
	}
	return g, nil
}

func orOff(s string) string {
	if s == "" {
		return "off"
	}
	return s
}

// dlpResults reports whether tool results are inspected.
func (g *Gateway) dlpResults() bool { return g.dlp != nil && g.dlp.results != "off" }

func (g *Gateway) recordDLP(server, direction, action string, f dlp.Findings) {
	if g.metrics == nil {
		return
	}
	for rule, n := range f {
		g.metrics.RecordDLP(server, direction, rule, action, n)
	}
}

// describeDLP lists findings as "rule x2, other x1", sorted, without any matched text.
func describeDLP(f dlp.Findings) string {
	rules := make([]string, 0, len(f))
	for r := range f {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	parts := make([]string, len(rules))
	for i, r := range rules {
		parts[i] = fmt.Sprintf("%s x%d", r, f[r])
	}
	return strings.Join(parts, ", ")
}

func addAudit(e *audit.Entry, f dlp.Findings) {
	if len(f) == 0 {
		return
	}
	if e.DLP == nil {
		e.DLP = map[string]int{}
	}
	for r, n := range f {
		e.DLP[r] += n
	}
}

// dlpArguments checks the params of a tools/call. It returns a reason (which
// starts with a stable code) when the call must be refused.
func (g *Gateway) dlpArguments(entry *audit.Entry, server string, mreq *mcp.Request, tc *mcp.ToolCallParams) (string, bool) {
	if g.dlp == nil || g.dlp.args == "off" || mreq == nil || mreq.Method != mcp.MethodToolsCall {
		return "", false
	}
	if tc != nil && g.dlp.allow[tc.Name] {
		return "", false
	}
	f, err := g.dlp.sc.ScanJSON(mreq.Params)
	if err != nil {
		// Policy has already parsed these params, so this is unexpected.
		if g.dlp.args == "block" {
			return fmt.Sprintf("%s: tools/call arguments cannot be read as JSON, so they cannot be checked (inspection.dlp.arguments: block)", policy.CodeDLPUninspectable), true
		}
		return "", false
	}
	if f.Total() == 0 {
		return "", false
	}
	addAudit(entry, f)
	g.recordDLP(server, "argument", g.dlp.args, f)
	if g.dlp.args == "block" {
		return fmt.Sprintf("%s: tool arguments contain a secret or sensitive value (%s); blocked by inspection.dlp.arguments: block", policy.CodeDLPArgument, describeDLP(f)), true
	}
	return "", false
}

// filterResult applies inspection.dlp.results to one JSON reply body. A
// non-empty reason means the reply must be replaced by an error.
func (g *Gateway) filterResult(body []byte) (out []byte, f dlp.Findings, reason string) {
	mode := g.dlp.results
	switch mode {
	case "redact":
		out, f, err := g.dlp.sc.RedactJSON(body)
		if err != nil {
			return nil, nil, uninspectable(mode, err)
		}
		return out, f, ""
	default: // warn, block
		f, err := g.dlp.sc.ScanJSON(body)
		if err != nil {
			if mode == "block" {
				return nil, nil, uninspectable(mode, err)
			}
			return body, nil, ""
		}
		if mode == "block" && f.Total() > 0 {
			return nil, f, fmt.Sprintf("%s: tool result contains a secret or sensitive value (%s); blocked by inspection.dlp.results: block", policy.CodeDLPResult, describeDLP(f))
		}
		return body, f, ""
	}
}

func uninspectable(mode string, err error) string {
	return fmt.Sprintf("%s: tool result cannot be read as JSON, so it cannot be checked (inspection.dlp.results: %s): %v", policy.CodeDLPUninspectable, mode, err)
}

// dlpResponse is the ModifyResponse step for a tools/call reply.
func (g *Gateway) dlpResponse(resp *http.Response, info *reqInfo) error {
	mode := g.dlp.results
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent || resp.ContentLength == 0 || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if enc := unsupportedEncoding(resp.Header); enc != "" {
		if mode == "warn" {
			return nil
		}
		return blockReply(resp, info,
			fmt.Sprintf("%s: backend sent Content-Encoding %s that was not requested, so the result cannot be checked", policy.CodeDLPUninspectable, enc),
			fmt.Sprintf("%s: reply could not be checked and was blocked", policy.CodeDLPUninspectable))
	}
	if info.method == "" && !isEventStream(resp.Header.Get("Content-Type")) && !isJSONType(resp.Header.Get("Content-Type")) {
		return nil // a GET answered with something that is not a message
	}
	if isEventStream(resp.Header.Get("Content-Type")) {
		// The stream is rewritten event by event, so the backend's length,
		// digest and validators no longer describe it.
		for _, h := range []string{"Content-Length", "Content-Md5", "Digest", "Etag"} {
			resp.Header.Del(h)
		}
		resp.ContentLength = -1
		resp.Body = &dlpSSEBody{g: g, src: resp.Body, lines: &sseLines{br: bufio.NewReader(resp.Body)}, info: info}
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		if errors.Is(err, errOverLimit) && info.blockReason != "" {
			return blockReply(resp, info, info.blockReason, info.blockReason)
		}
		return err
	}
	if len(body) == 0 {
		resp.Body.Close()
		resp.Body = http.NoBody
		return nil
	}
	out, f, reason := g.filterResult(body)
	addDLP(info, f)
	g.recordDLP(info.server, "result", mode, f)
	if reason != "" {
		return blockReply(resp, info, reason, reason)
	}
	if bytes.Equal(out, body) {
		resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}
	setJSONBody(resp, out)
	return nil
}

func isJSONType(ct string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func addDLP(info *reqInfo, f dlp.Findings) {
	if len(f) == 0 {
		return
	}
	if info.dlp == nil {
		info.dlp = dlp.Findings{}
	}
	info.dlp.Merge(f)
}

// dlpSSEBody filters a server-sent event stream one event at a time. Each
// event's data is read as one JSON-RPC message and passed through the same
// rules as a plain reply. A secret split across events is not found.
// Line endings are normalised to LF; an event the stream ends in the middle
// of is dropped (a client would not dispatch it either).
type dlpSSEBody struct {
	g     *Gateway
	src   io.ReadCloser
	lines *sseLines
	info  *reqInfo
	out   bytes.Buffer
	done  bool
	err   error
}

func (b *dlpSSEBody) Read(p []byte) (int, error) {
	for b.out.Len() == 0 {
		if b.done {
			if b.err != nil {
				return 0, b.err
			}
			return 0, io.EOF
		}
		b.nextEvent()
	}
	return b.out.Read(p)
}

func (b *dlpSSEBody) Close() error { return b.src.Close() }

func (b *dlpSSEBody) nextEvent() {
	var other, data []string
	hasData := false
	for {
		line, err := b.lines.next()
		if err != nil {
			b.done = true
			if err != io.EOF && !strings.Contains(err.Error(), "ends inside a line") {
				b.err = err
			}
			return
		}
		if line == "" {
			break
		}
		if v, ok := strings.CutPrefix(line, "data"); ok && (v == "" || v[0] == ':') {
			v = strings.TrimPrefix(v, ":")
			data = append(data, strings.TrimPrefix(v, " "))
			hasData = true
			continue
		}
		other = append(other, line)
	}
	mode := b.g.dlp.results
	var f dlp.Findings
	// Fields other than data (comments, id, event, retry) are plain text.
	for i, l := range other {
		red, ff := b.g.dlp.sc.Redact(l)
		if mode == "redact" {
			other[i] = red
		}
		if len(ff) > 0 {
			if f == nil {
				f = dlp.Findings{}
			}
			f.Merge(ff)
		}
	}
	var out []string
	if hasData {
		joined := strings.Join(data, "\n")
		if strings.TrimSpace(joined) != "" {
			res, ff, reason := b.g.filterResult([]byte(joined))
			if reason != "" {
				b.block(f, ff, reason)
				return
			}
			if f == nil {
				f = dlp.Findings{}
			}
			f.Merge(ff)
			joined = string(res)
		}
		out = strings.Split(joined, "\n")
	}
	if mode == "block" && f.Total() > 0 {
		b.block(f, nil, fmt.Sprintf("%s: tool result contains a secret or sensitive value (%s); blocked by inspection.dlp.results: block", policy.CodeDLPResult, describeDLP(f)))
		return
	}
	addDLP(b.info, f)
	b.g.recordDLP(b.info.server, "result", mode, f)
	for _, l := range other {
		b.out.WriteString(l + "\n")
	}
	if hasData {
		for _, l := range out {
			b.out.WriteString("data: " + l + "\n")
		}
	}
	b.out.WriteString("\n")
}

// block ends the stream with a JSON-RPC error event. The headers have gone
// out already, so the status cannot change.
func (b *dlpSSEBody) block(f, ff dlp.Findings, reason string) {
	all := dlp.Findings{}
	all.Merge(f)
	all.Merge(ff)
	addDLP(b.info, all)
	b.g.recordDLP(b.info.server, "result", "block", all)
	b.info.blockReason = reason
	msg, _ := json.Marshal(mcp.NewRawErrorResponse(b.info.id, -32000, reason))
	b.out.WriteString("event: message\ndata: " + string(msg) + "\n\n")
	b.done = true
}

// dlpCacheHit audits a cached reply under inspection.dlp.results: warn. In
// redact and block mode the stored body is already clean (the cache keeps
// what the client was sent, and a blocked reply is never stored), so no work
// is repeated.
func (g *Gateway) dlpCacheHit(entry *audit.Entry, server string, hit *cache.Entry, tc *mcp.ToolCallParams) {
	if g.dlp == nil || g.dlp.results != "warn" || (tc != nil && g.dlp.allow[tc.Name]) {
		return
	}
	if f, err := g.dlp.sc.ScanJSON(hit.Body); err == nil {
		addAudit(entry, f)
		g.recordDLP(server, "result", "warn", f)
	}
}

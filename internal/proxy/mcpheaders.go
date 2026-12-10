package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

// MCP revision 2026-07-28 has clients repeat parts of the body in headers so
// that load balancers can route without reading it. Policy here reads the
// body; something behind the gateway may act on the header. When the two
// disagree, one of them is looking at a request that does not exist, so the
// request is refused.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#server-validation
const (
	headerMCPMethod  = "Mcp-Method"
	headerMCPName    = "Mcp-Name"
	headerMCPVersion = "Mcp-Protocol-Version" // canonical form of MCP-Protocol-Version

	// rpcHeaderMismatch is the spec's JSON-RPC error code for the refusal.
	rpcHeaderMismatch = -32020

	// mirrorVersion is the first protocol revision that requires the headers.
	mirrorVersion = "2026-07-28"
)

// checksMCPHeaders reports whether the request carries a header that mirrors
// the body, or must. The body is then parsed as strictly as with a policy: a
// comparison with a body that a backend reads differently would prove nothing,
// and a body this package can't read would escape the check for missing headers.
func checksMCPHeaders(h http.Header) bool {
	return len(mirrorValues(h, headerMCPMethod)) > 0 || len(mirrorValues(h, headerMCPName)) > 0 || requiresMCPHeaders(h)
}

// mirrorValues returns every value of the header name, also under a spelling
// with underscores: a CGI-style server reads Mcp_Name and Mcp-Name as one.
func mirrorValues(h http.Header, name string) []string {
	var vals []string
	for k, v := range h {
		if strings.EqualFold(strings.ReplaceAll(k, "_", "-"), name) {
			vals = append(vals, v...)
		}
	}
	return vals
}

// screenHeaders compares the Mcp-Method and Mcp-Name headers with the body
// that screen accepted as req (nil when it is not an MCP request), and returns
// why the request is refused, or nil.
//
// A missing header is refused only when the client declares a protocol
// version that requires it, and only on a request with an id: the spec leaves
// the headers of notifications undefined. Mcp-Name on a method for which the
// spec gives it no meaning is ignored.
func screenHeaders(h http.Header, body []byte, req *mcp.Request) *rejection {
	refuse := func(reason string) *rejection {
		rej := &rejection{reason: reason, code: policy.CodeHeaderMismatch, rpcCode: rpcHeaderMismatch}
		if req != nil {
			rej.method = req.Method
		}
		return rej
	}
	methods, names := mirrorValues(h, headerMCPMethod), mirrorValues(h, headerMCPName)
	if req == nil {
		// No body, as on a GET, leaves nothing to compare with. Any other
		// body that names no method contradicts a header that does.
		if len(methods) > 0 && len(bytes.Trim(body, jsonSpace)) > 0 {
			return refuse("Mcp-Method header is set but the request body has no method")
		}
		return nil
	}
	required := req.ID != nil && requiresMCPHeaders(h)

	if required && len(h.Values(headerMCPMethod)) == 0 {
		return refuse("Mcp-Method header is missing; protocol version " + mirrorVersion + " and later require it")
	}
	for _, v := range methods {
		if v != req.Method {
			return refuse("Mcp-Method header does not match the method in the request body")
		}
	}

	key := nameKey(req.Method)
	if key == "" {
		return nil
	}
	if required && len(h.Values(headerMCPName)) == 0 {
		return refuse("Mcp-Name header is missing; protocol version " + mirrorVersion + " and later require it for " + req.Method)
	}
	if len(names) == 0 {
		return nil
	}
	want, ok := paramString(req.Params, key)
	if !ok {
		return refuse("Mcp-Name header is set but params." + key + " in the request body cannot be read")
	}
	for _, v := range names {
		got, ok := decodeHeaderValue(v)
		if !ok {
			return refuse("Mcp-Name header is not plain ASCII or valid =?base64?...?= encoding")
		}
		if got != want {
			return refuse("Mcp-Name header does not match params." + key + " in the request body")
		}
	}
	return nil
}

// requiresMCPHeaders reports whether the client declares a protocol version
// that requires the mirrored headers. Versions are dates, so they compare as
// strings; anything that is not shaped like one declares nothing.
func requiresMCPHeaders(h http.Header) bool {
	for _, v := range h.Values(headerMCPVersion) {
		if isDate(v) && v >= mirrorVersion {
			return true
		}
	}
	return false
}

// isDate reports whether v has the form YYYY-MM-DD.
func isDate(v string) bool {
	if len(v) != len(mirrorVersion) {
		return false
	}
	for i := range len(v) {
		if i == 4 || i == 7 {
			if v[i] != '-' {
				return false
			}
		} else if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// nameKey is the params key that Mcp-Name mirrors for method, or "".
func nameKey(method string) string {
	switch method {
	case mcp.MethodToolsCall, "prompts/get":
		return "name"
	case "resources/read":
		return "uri"
	}
	return ""
}

// paramString returns the string params[key]. It fails when a backend could
// read another value there: a duplicate or case-variant key, a value that is
// not a string, or half of a surrogate pair.
func paramString(params json.RawMessage, key string) (string, bool) {
	if mcp.CheckExactKeys(params, key) != nil {
		return "", false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(params, &m) != nil {
		return "", false
	}
	raw := m[key]
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil || hasLoneSurrogate(raw) {
		return "", false
	}
	return s, true
}

// hasLoneSurrogate reports whether the JSON string raw escapes half of a
// surrogate pair. It stands for no character: encoding/json reads it as
// U+FFFD, other parsers keep it or fail.
func hasLoneSurrogate(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		r := escapedUnit(raw[i:])
		if r < 0 { // a two-character escape
			i++
			continue
		}
		i += 5
		if !utf16.IsSurrogate(r) {
			continue
		}
		if utf16.DecodeRune(r, escapedUnit(raw[i+1:])) == utf8.RuneError {
			return true
		}
		i += 6
	}
	return false
}

// escapedUnit returns the UTF-16 code unit of the \uXXXX escape that b starts
// with, or -1.
func escapedUnit(b []byte) rune {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return -1
	}
	n, err := strconv.ParseUint(string(b[2:6]), 16, 16)
	if err != nil {
		return -1
	}
	return rune(n)
}

// decodeHeaderValue returns the value that v stands for. A value that does
// not fit in a plain ASCII header is sent as =?base64?...?=, and so is a plain
// one that happens to look like that, so the markers always mean encoded.
func decodeHeaderValue(v string) (string, bool) {
	const prefix, suffix = "=?base64?", "?="
	for i := range len(v) {
		if v[i] < ' ' || v[i] > '~' {
			return "", false
		}
	}
	if !strings.HasPrefix(v, prefix) || !strings.HasSuffix(v, suffix) {
		return v, true
	}
	enc, ok := strings.CutSuffix(v[len(prefix):], suffix)
	if !ok { // "=?base64?=": the two markers share a character
		return "", false
	}
	dec, err := base64.StdEncoding.Strict().DecodeString(enc)
	if err != nil {
		return "", false
	}
	return string(dec), true
}

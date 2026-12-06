// Package mcp defines MCP protocol message types for the gateway.
// The gateway needs to understand MCP messages to enforce tool-level
// policies, log audit trails, and apply rate limits per tool.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RawResponse is a JSON-RPC response whose id is kept as the exact bytes
// received. Use it for replies that echo a client's id: decoding the id into
// an any turns a large integer into a float64 and returns a different value.
// A nil ID encodes as null.
type RawResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// NewRawErrorResponse builds an error reply that echoes id exactly.
func NewRawErrorResponse(id json.RawMessage, code int, message string) *RawResponse {
	return &RawResponse{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: code, Message: message}}
}

// ErrAmbiguousKeys is returned by CheckExactKeys.
var ErrAmbiguousKeys = errors.New("ambiguous JSON object keys")

// maxKeyCheckDepth bounds the recursion of CheckNoDuplicateKeys.
const maxKeyCheckDepth = 512

// CheckNoDuplicateKeys returns ErrAmbiguousKeys when any JSON object in data,
// at any depth, has the same key twice. Go keeps the last value; other parsers
// keep the first, so the two sides would read different messages. Documents
// nested deeper than 512 levels also return ErrAmbiguousKeys. Invalid JSON
// returns nil: callers parse it separately.
func CheckNoDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	err := walkKeys(dec, 0)
	if errors.Is(err, ErrAmbiguousKeys) {
		return err
	}
	return nil
}

func walkKeys(dec *json.Decoder, depth int) error {
	if depth > maxKeyCheckDepth {
		return ErrAmbiguousKeys
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := kt.(string)
			if seen[key] {
				return ErrAmbiguousKeys
			}
			seen[key] = true
			if err := walkKeys(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkKeys(dec, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing delimiter
	return err
}

// CheckExactKeys walks the top-level keys of a JSON object and returns
// ErrAmbiguousKeys when a key matches one of names only case-insensitively
// (Go's decoder accepts "Method" for "method"; other parsers do not) or when
// a name appears more than once. Two parsers disagreeing about such a message
// is how a request or reply is made to look different to the gateway than to
// the party behind it. Input that is not a JSON object, or is not valid JSON,
// returns nil: callers parse it separately and handle those failures.
func CheckExactKeys(data []byte, names ...string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil
		}
		key, _ := kt.(string)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil
		}
		for _, n := range names {
			if !strings.EqualFold(key, n) {
				continue
			}
			if key != n || seen[n] {
				return ErrAmbiguousKeys
			}
			seen[n] = true
		}
	}
	return nil
}

// FoldKey maps a key to a canonical form shared by every key that
// strings.EqualFold treats as equal to it: each rune becomes the smallest
// rune of its simple-folding orbit. Go's decoder matches JSON keys to struct
// fields this way, so keys with the same FoldKey can be read as one field by
// a backend even though a policy looks them up by exact name.
func FoldKey(s string) string {
	return strings.Map(func(r rune) rune {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		return m
	}, s)
}

// Request represents a JSON-RPC 2.0 request used by MCP.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response represents a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Notification represents a JSON-RPC notification (no ID).
type Notification struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// ToolCallParams represents the params for a tools/call request.
type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// ToolsListResult represents the result payload of a tools/list response.
// Each tool is kept as a raw message so the gateway can hash the exact bytes
// the upstream advertised (name, description, and full input schema) and
// re-serialize the surviving tools without lossy round-tripping.
type ToolsListResult struct {
	Tools      []json.RawMessage `json:"tools"`
	NextCursor string            `json:"nextCursor,omitempty"`
}

// ParseToolsListResult extracts the tools array from a tools/list result.
func ParseToolsListResult(result json.RawMessage) (*ToolsListResult, error) {
	var r ToolsListResult
	if err := json.Unmarshal(result, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ToolName extracts the "name" field from a raw tool object, or "" if absent.
func ToolName(raw json.RawMessage) string {
	var t struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(raw, &t)
	return t.Name
}

const (
	MethodToolsCall    = "tools/call"
	MethodToolsList    = "tools/list"
	MethodInitialize   = "initialize"
	MethodInitialized  = "notifications/initialized"
	MethodPing         = "ping"
	MethodResourceRead = "resources/read"
	MethodResourceList = "resources/list"
	MethodPromptGet    = "prompts/get"
	MethodPromptList   = "prompts/list"
)

// knownMethods lists the methods of MCP spec revision 2025-11-25.
var knownMethods = map[string]bool{
	MethodToolsCall: true, MethodToolsList: true, MethodInitialize: true,
	MethodInitialized: true, MethodPing: true, MethodResourceRead: true,
	MethodResourceList: true, MethodPromptGet: true, MethodPromptList: true,
	"resources/templates/list": true, "resources/subscribe": true,
	"resources/unsubscribe": true, "completion/complete": true,
	"logging/setLevel": true, "roots/list": true,
	"sampling/createMessage": true, "elicitation/create": true,
	"notifications/cancelled": true, "notifications/progress": true,
	"notifications/message": true, "notifications/resources/updated": true,
	"notifications/resources/list_changed": true,
	"notifications/tools/list_changed":     true,
	"notifications/prompts/list_changed":   true,
	"notifications/roots/list_changed":     true,
	"tasks/get":                            true, "tasks/result": true, "tasks/list": true,
	"tasks/cancel": true, "notifications/tasks/status": true,
	"notifications/elicitation/complete": true,
}

// KnownMethod reports whether m is a method defined by the MCP specification.
// Metrics use it to keep client-chosen method names out of labels.
func KnownMethod(m string) bool { return knownMethods[m] }

// ValidMethod reports whether m is a method name a gateway can judge exactly
// as a backend would: non-empty, no leading or trailing whitespace, and no
// control characters (U+0000 to U+001F, U+007F). A backend that trims the
// method or stops at a NUL would otherwise run a method the policy never saw
// under that name (#70).
func ValidMethod(m string) bool {
	if m == "" {
		return false
	}
	for _, r := range m {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	first, _ := utf8.DecodeRuneInString(m)
	last, _ := utf8.DecodeLastRuneInString(m)
	return !unicode.IsSpace(first) && !unicode.IsSpace(last)
}

func ParseRequest(data []byte) (*Request, error) {
	var req Request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	if req.Method == "" {
		return nil, nil
	}
	return &req, nil
}

// RawID returns the id field of a JSON-RPC message as raw bytes, or nil when
// the message has none (a notification) or does not parse. Unlike Request.ID
// this preserves the id exactly as sent: decoding into an any would turn a
// large integer id into a float64 and hand the client back a different value.
func RawID(data []byte) json.RawMessage {
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil
	}
	return m.ID
}

func ParseToolCall(req *Request) (*ToolCallParams, error) {
	if req.Method != MethodToolsCall {
		return nil, nil
	}
	var params ToolCallParams
	// UseNumber keeps numbers as their exact text. Decoding into float64 turns
	// 9007199254740993 into 9007199254740992 and lets policy rules alias
	// integers above 2^53 (#69).
	dec := json.NewDecoder(bytes.NewReader(req.Params))
	dec.UseNumber()
	if err := dec.Decode(&params); err != nil {
		return nil, err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data after tool call params")
	}
	return &params, nil
}

func NewErrorResponse(id any, code int, message string) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
}

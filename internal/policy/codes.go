package policy

// Code is a stable, machine-readable reason for a refusal. The strings are a
// contract shared with other implementations of the policy engine (see
// testdata/conformance): they must never change, and a new refusal gets a new
// code. The human-readable Reason text may be reworded freely; match on Code.
type Code string

// Codes returned in Result.Code when policy denies a request (HTTP 403).
const (
	// CodeReadOnly: the policy is read_only and the request is a tools/call.
	CodeReadOnly Code = "read_only"
	// CodeToolDenied: the tool is in deny_tools.
	CodeToolDenied Code = "tool_denied"
	// CodeToolNotAllowed: allow_tools is set and does not list the tool.
	CodeToolNotAllowed Code = "tool_not_allowed"
	// CodeParamsUnparseable: tools/call params could not be read as a tool call.
	CodeParamsUnparseable Code = "params_unparseable"
	// CodeArgKeyAmbiguous: an argument name differs from a rule's, or from
	// another argument's, only in case.
	CodeArgKeyAmbiguous Code = "arg_key_ambiguous"
	// CodeArgRequired: a required argument is missing.
	CodeArgRequired Code = "arg_required"
	// CodeArgNonScalar: a rule targets an object, array or null argument.
	CodeArgNonScalar Code = "arg_non_scalar"
	// CodeArgRuleViolated: an argument fails equals, one_of, prefix, suffix or regex.
	CodeArgRuleViolated Code = "arg_rule_violated"
	// CodeArgNumberUnsupported: a rule targets a number whose decimal exponent
	// is outside -400..400, which the engine will not expand and compare.
	CodeArgNumberUnsupported Code = "arg_number_unsupported"
	// CodeToolSchemaChanged: inspection.tool_integrity is enforce and the
	// tool's latest advertised schema differs from its pin. Raised by the
	// gateway's integrity store, not the policy engine, so no conformance
	// vector carries it.
	CodeToolSchemaChanged Code = "tool_schema_changed"
	// CodeToolNotPinned: inspection.tool_integrity is enforce and the gateway
	// has not seen this tool name in a tools/list reply from the server.
	CodeToolNotPinned Code = "tool_not_pinned"
	// CodeDLPArgument: inspection.dlp.arguments is block and a tools/call
	// argument matched a rule (HTTP 403). The matched text is never reported.
	CodeDLPArgument Code = "dlp_argument"
	// CodeDLPResult: inspection.dlp.results is block and a tool result
	// matched a rule (HTTP 502; the reply is replaced by a JSON-RPC error).
	CodeDLPResult Code = "dlp_result"
	// CodeDLPUninspectable: inspection.dlp is block (or results is redact) and
	// the gateway could not read the message as JSON, so it could not be checked (fail closed).
	CodeDLPUninspectable Code = "dlp_uninspectable"
)

// Codes for requests the gateway refuses with HTTP 400 before policy
// evaluates them, because policy could not read them exactly as the backend
// would. Defined here so all codes live in one list.
const (
	// CodeBatchUnsupported: the body is a JSON array (a JSON-RPC batch).
	CodeBatchUnsupported Code = "batch_unsupported"
	// CodeInvalidUTF8: the body is not valid UTF-8.
	CodeInvalidUTF8 Code = "invalid_utf8"
	// CodeByteOrderMark: the body starts with a UTF-8 byte order mark
	// (reported only when inspection is on; otherwise CodeInvalidJSON).
	CodeByteOrderMark Code = "byte_order_mark"
	// CodeInvalidJSON: the body is not exactly one valid JSON value (invalid
	// JSON, trailing data, or non-JSON whitespace around the value).
	CodeInvalidJSON Code = "invalid_json"
	// CodeInvalidMessage: valid JSON that is not a readable JSON-RPC message
	// (wrong-typed jsonrpc, method or id; not an object; no method, result
	// or error).
	CodeInvalidMessage Code = "invalid_message"
	// CodeAmbiguousKeys: duplicate or case-variant top-level jsonrpc, id,
	// method or params keys (or, with inspection on, duplicates at any depth).
	CodeAmbiguousKeys Code = "ambiguous_keys"
	// CodeInvalidID: the request id is null or not a string or float64-exact number.
	CodeInvalidID Code = "invalid_id"
	// CodeAmbiguousParams: duplicate or case-variant name/arguments keys in
	// tools/call params, or any duplicate key inside them.
	CodeAmbiguousParams Code = "ambiguous_params"
	// CodeInvalidToolCall: tools/call params are missing, wrong-typed, or have an empty name.
	CodeInvalidToolCall Code = "invalid_tool_call"
	// CodeHeaderMismatch: the Mcp-Method or Mcp-Name header does not match the
	// body, cannot be decoded, or is missing although the client declares a
	// protocol version that requires it.
	CodeHeaderMismatch Code = "header_mismatch"
)

// CodeRequestTooLarge: the request body is larger than limits.max_request_bytes.
// The gateway refuses it with HTTP 413 before reading the rest of it, with or
// without a policy or inspection. It is not a policy decision and no vector
// can carry a body that size, so it is covered by Go tests.
const CodeRequestTooLarge Code = "request_too_large"

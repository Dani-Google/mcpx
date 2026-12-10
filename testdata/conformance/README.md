# Policy conformance vectors

Language-neutral test vectors for mcpx's policy engine. Each case is a policy,
the exact bytes of one HTTP request body, and the decision the gateway must
reach. The Go gateway runs every vector in CI
(`internal/proxy/conformance_test.go`), so the vectors are checked against the
reference implementation. Any other implementation (a Rust or Python add-on)
must reach the same decision and the same reason code for every case.

## Files

One YAML file per area. Each file holds a top-level `cases:` list.

| File | Covers |
| --- | --- |
| `lists.yaml` | `allow_tools`, `deny_tools`, exact name matching |
| `read_only.yaml` | `read_only` |
| `arguments.yaml` | per-tool argument rules, value normalization, case-folded argument names |
| `keys.yaml` | duplicate and case-variant JSON keys |
| `utf8.yaml` | invalid UTF-8, byte order mark |
| `batch.yaml` | JSON-RPC batches |
| `failclosed.yaml` | the fail-closed parsing rules (#50): whitespace classes, trailing data, wrong types, unreadable `tools/call` params, strict mode |
| `headers.yaml` | `Mcp-Method` and `Mcp-Name` request headers compared with the body (#91) |
| `empty.yaml` | no policy and empty policy |
| `clients.yaml` | per-client overrides |

## Case format

```yaml
- id: deny-listed-tool            # unique across all files
  description: "A tool in deny_tools is denied."
  policy: {deny_tools: [rm]}      # the server's policy block; omit for "no policy"
  client: "alice"                 # optional: calling client identity; omit for none
  client_policies:                # optional: client name -> override policy for this server
    alice: {read_only: true}
  inspection: true                # optional, default false: gateway inspection is on
  both_modes: true                # optional: run twice, inspection off and on, with the same expectation
  request: {body: "..."}          # the exact request body, see below
  expect: {decision: deny, code: tool_denied}
```

`policy` and each client policy use the same fields as the `policy:` block in
`mcpx.yaml` (`read_only`, `allow_tools`, `deny_tools`, `tool_rules` with
`args` rules `equals`, `one_of`, `prefix`, `suffix`, `regex`, `required`).
An omitted `policy` means the server has none; `policy: {}` is an empty policy.
A policy with none of `read_only`, a non-empty `allow_tools` or `deny_tools`,
or a non-empty `tool_rules` is "empty": it restricts nothing, and without
inspection the request is not examined at all.

### Request bytes

Set exactly one of:

- `body`: the body as a UTF-8 string, written as a YAML double-quoted string.
  Escapes such as `\u00a0`, `\t` and `\u000b` produce those characters,
  encoded as UTF-8.
- `body_hex`: the body as lower-case hex, for bytes a string cannot hold
  (invalid UTF-8, a byte order mark).
- `body_base64`: the same, as standard base64.

The body is passed to the engine untouched: no trimming, no re-encoding.

### Request headers

`request.headers` is optional: a map of header name to value, as received.
Names are case-insensitive, values are not. Only `headers.yaml` uses it; a case
without it has none of the headers in step 3 below.

### Expected result

`expect.decision` is one of:

| Decision | Meaning | HTTP | JSON-RPC error code |
| --- | --- | --- | --- |
| `allow` | the request is forwarded to the backend | forwarded | none |
| `deny` | the request was read and policy refused it | 403 | `-32600` |
| `reject` | the request could not be read the way a backend would read it, so it was refused before policy ran | 400 | `expect.rpc_code` |

`allow` carries no `code`. `deny` and `reject` carry `code`, a reason code from
the list below. `reject` also carries `rpc_code`, the JSON-RPC error code in
the 400 reply. Human-readable messages are not part of the contract and may be
reworded; the codes and the decision are.

An implementation passes a case when decision, code and (for `reject`)
`rpc_code` all match.

## How the decision is made

1. If inspection is on, the body is parsed strictly. Otherwise, if the server
   or the calling client has an effective policy, the body is screened by the
   narrower policy-mode checks, and so it is when the request has an
   `Mcp-Method` or `Mcp-Name` header, or an `MCP-Protocol-Version` that
   requires them (step 3). With none of these, nothing is checked.
2. For a `tools/call`, params with duplicate or case-variant `name` or
   `arguments` keys, or a duplicate key at any depth, are rejected (this runs
   even with no policy). With a policy or inspection, params that do not parse
   or have an empty name are rejected.
3. `Mcp-Method` must equal `method`, and `Mcp-Name` must equal `params.name`
   (`tools/call`, `prompts/get`) or `params.uri` (`resources/read`); on other
   methods `Mcp-Name` is ignored. An `Mcp-Name` of the form `=?base64?...?=` is
   decoded first (standard Base64 with padding). A missing header is fine,
   unless `MCP-Protocol-Version` is a date of `2026-07-28` or later and the
   message has an `id`. A name spelled with underscores (`Mcp_Name`) counts as
   the same header when values are compared, not when a header is required.
   This runs even with no policy.
4. The server policy and then the client override (if any) are evaluated.
   Order inside one policy: `read_only`, `deny_tools`, `allow_tools`, then
   argument rules. Both policies must allow; the first denial is reported.
5. A body that is not an MCP request (no `method` key, such as `{}`, `null`, an
   empty body) passes through as `allow`. A `method` key that is not a
   non-empty string is `invalid_message`.

## Reason codes

Stable strings. They never change; new refusals get new codes.

Decision `deny`:

| Code | Meaning |
| --- | --- |
| `read_only` | policy is `read_only` and the request is a `tools/call` |
| `tool_denied` | the tool is in `deny_tools` |
| `tool_not_allowed` | `allow_tools` is set and does not list the tool |
| `arg_key_ambiguous` | for a tool with rules, an argument name equals a rule name or another argument only after case folding |
| `arg_required` | a `required` argument is missing |
| `arg_non_scalar` | a rule targets an object, array or null |
| `arg_number_unsupported` | a rule targets a non-zero number whose scientific exponent is outside -400..400, or whose exponent text has more than 4 digits after leading zeros (see value rules) |
| `arg_rule_violated` | a value fails `equals`, `one_of`, `prefix`, `suffix` or `regex` |
| `params_unparseable` | `tools/call` params unreadable; only the engine itself reports this, the gateway rejects such requests earlier as `invalid_tool_call` |

Decision `reject`:

| Code | Meaning | `rpc_code` |
| --- | --- | --- |
| `batch_unsupported` | body is a JSON array | -32600 |
| `invalid_utf8` | body is not valid UTF-8 | -32700 |
| `byte_order_mark` | body starts with a BOM | -32700 |
| `invalid_json` | not exactly one valid JSON value: syntax error, trailing data, or non-JSON whitespace (anything but space, tab, CR, LF) around it | -32700 |
| `invalid_message` | valid JSON that is not a readable JSON-RPC message (wrong-typed `jsonrpc`, `method` or `id`, not an object) | -32600 |
| `ambiguous_keys` | duplicate or case-variant top-level `jsonrpc`, `id`, `method` or `params` (with inspection, a duplicate at any depth) | -32600 |
| `invalid_id` | `id` is null, or is not a string or number, or is a number that fails any of these: at most 64 raw characters, exponent between -400 and 400, a finite float64, parses exactly as a rational number (Go `big.Rat`); strings are always fine | -32600 |
| `ambiguous_params` | `tools/call` params with duplicate or case-variant `name` or `arguments`, or a duplicate key at any depth | -32602 |
| `invalid_tool_call` | `tools/call` params missing, wrong-typed, or with an empty or missing `name` | -32602 |
| `header_mismatch` | `Mcp-Method` or `Mcp-Name` differs from the body, cannot be decoded, or is missing although the declared protocol version requires it | -32020 |

One more code has no vector, because a vector cannot carry a body that large: `request_too_large`. The gateway answers HTTP 413 with JSON-RPC error `-32600` (id `null`) when a request body is over `limits.max_request_bytes` (default 4 MiB; exactly the limit is allowed). It is covered by Go tests in `internal/proxy/requestlimit_test.go`.

## Value rules the vectors pin down

- Tool names, methods and argument names match exactly: no case folding, no
  trimming, no Unicode normalization (except the case-fold collision check for
  arguments of tools that have rules).
- Case folding for that check is Unicode simple folding (Go `strings.EqualFold`
  / `unicode.SimpleFold`), so U+017F matches `s` and U+212A matches `k`.
- Argument values compare as strings: strings as is, booleans as `true` /
  `false`. Numbers are compared as exact decimal text, never as float64
  (issue #69). The implementation takes the number's literal text from the
  request and rewrites it in plain decimal without changing its value:
  1. keep a leading `-`; drop a `+` in the exponent;
  2. expand any exponent (`e` or `E`) into plain digits, no exponent in the
     output;
  3. drop leading zeros of the integer part (keep one `0` before a point) and
     trailing zeros of the fraction, and the point itself if no fraction is
     left;
  4. any zero (`0`, `0.0`, `0e5`, `-0.0e-99999`) becomes `0`, or `-0` if it had
     a `-`, whatever its exponent; zero is checked before the exponent limit;
  5. leading zeros in the exponent do not count: `1e00005` is `100000`.
  So `1.0` is `1`, `1e2` is `100`, `1.500` is `1.5`, `1e21` is
  `1000000000000000000000`, `1e-7` is `0.0000001`, `-0` and `-0.0` are `-0`,
  and `9007199254740993` stays `9007199254740993` (2^53+1 is not 2^53).
  This needs only string and integer-exponent arithmetic, so a Rust or Python
  port must not parse the value into a float or a fixed-width integer.
  If the scientific exponent of a non-zero value (the exponent when it is
  written as `d.ddd` times a power of ten) is outside -400..400, or the
  exponent text has more than 4 digits after leading zeros, the number is not
  expanded: a rule on that argument is denied with `arg_number_unsupported`. An argument with no rule
  is never examined. Before #69 the gateway used float64, so `1e999` (and any
  value that overflows float64) made the whole call unreadable; it now only
  matters if a rule targets it.
- `regex` uses Go RE2 syntax and matches anywhere unless anchored. Python's
  `re` is not RE2: use the `re2` bindings, or stay inside the portable subset
  (literals, character classes, anchors, groups, `*`, `+`, `?`, alternation;
  no look-around, no back-references).

## Deliberately lenient cases

Without inspection, a body that carries no `method` key is passed through as
`allow` even when a policy is configured: an empty body, a body of only JSON
whitespace, `null` and `{}`. They name nothing to run, so there is nothing for
policy to judge. These are vectors in `failclosed.yaml`.

A body whose `method` key is present but is not a non-empty string (`null`,
a number, a boolean, an array, an object, `""`) is refused as
`invalid_message` in both modes (#70), and so is a string method with
leading or trailing whitespace or any control character (U+0000 to U+001F,
U+007F), such as `"tools/call "`. Duplicate `method` keys are refused as
`ambiguous_keys` first, so a non-string value cannot hide in either position.

Since #71 both modes agree on the envelope: BOM, batch, UTF-8, trailing data,
top-level duplicate and case-variant keys, `id`, `jsonrpc` and `method` types,
and duplicates inside `tools/call` params give the same decision and code, and
the vectors for them carry `both_modes: true`. The only differences left, each
pinned by a vector with an explicit `inspection` flag:

- A body with no `method` key (`{}`, `null`, an empty body, a response with no
  `result` or `error`) passes with only a policy; `1`, `"x"` and `true` are
  refused in both modes; inspection refuses it
  as `invalid_message`.
- A duplicate key outside the top level and `tools/call` params is refused
  (`ambiguous_keys`) only with inspection.

## Adding a case

Add it to the matching file, give it a unique `id`, and run
`go test ./internal/proxy -run Conformance`. Never edit an existing case to
make an implementation pass; a changed expectation is a change to the
contract and needs its own issue.

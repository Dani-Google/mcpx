# Security model

mcpx is a security gateway, so it should say plainly what it defends, how, and what it does not. This page maps known MCP attacks to mcpx's controls, with sources, and states the limits of a deterministic proxy. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Design stance

mcpx's defensible niche is **deterministic identity, integrity, and policy enforcement**: checks that are exact, fast, and not themselves bypassable by clever wording. It does **not** claim to detect prompt injection in natural-language tool descriptions or tool output, because regex and LLM filters are bypassable and create a false sense of safety. The one content check it offers, the opt-in [tool result scan](#tool-result-scan), is a best-effort filter for known patterns and says so. The MCP security literature is clear that runtime-output injection "must be addressed at the agent system level," not by a content-matching proxy ([CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe), [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)).

This applies to the gateway. The separate `mcpx scan` command does match known attack patterns in tool definitions, but it only reports findings for a person to review, and it never blocks or rewrites traffic by itself. See [scanning](scanning.md).

## Threat coverage

| Attack | What it is | mcpx control | Coverage |
|---|---|---|---|
| **Rug-pull / tool mutation** | A server silently changes a tool's definition *after* the client approved it (post-approval `tools/list` schema or description change) | **Tool integrity pinning**: SHA-256 over each tool's *full* schema on first sighting; `warn` logs drift, `enforce` drops the mutated tool from `tools/list` and refuses `tools/call` to it (and to any tool it has not seen listed) | Strong (exact) |
| **Full-schema poisoning (FSP)** | Malicious instructions hidden in parameter names, enums, or defaults: not just the description ([CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe)) | Pinning hashes the **entire** tool object, so any schema change is caught regardless of where it hides | Strong against *changes*; see limits below |
| **Cross-server shadowing** | A poisoned tool on one server alters behavior of a trusted tool on another ([Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)) | Per-server pinning + tool-list filtering reduce the surface; a newly appearing/mutated tool is flagged | Partial |
| **Token passthrough** | The gateway forwards the client's token to an upstream that wasn't its intended audience | mcpx validates the token's **audience** and does not forward it; upstream credentials are separate | Strong |
| **Confused deputy** | A token issued for one party is accepted by another | **RFC 8707 audience binding**: a token is rejected unless its `aud` claim names this gateway | Strong |
| **Unauthorized tool access** | Any client calling any tool | **Policy engine** (allow/deny/read-only) + **tools/list filtering** so the model never even sees denied tools | Strong |
| **Resource exhaustion** | Hammering expensive tools; oversized request or reply bodies | Global + per-tool **rate limiting**; `limits:` caps on client request bodies (default 4 MiB, `413`) and backend replies | Good |
| **Header / body mismatch** | A client sends a harmless `Mcp-Name` header over a body that calls another tool, so a load balancer or backend that routes on the header and one that reads the body see different calls | The gateway decides on the body and refuses a request whose `Mcp-Method` or `Mcp-Name` header disagrees with it (`400`, JSON-RPC code `-32020`), as the [MCP spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#server-validation) requires. `Mcp-Param-*` headers, which repeat tool arguments, are passed on unchecked, so nothing behind mcpx should trust them. See [Request headers](transports.md#request-headers) | Strong for method and name, none for `Mcp-Param-*` |
| **Tool-description prompt injection** | Imperative instructions embedded in a description the model reads ([Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)) | Pinning detects *changes*; least-privilege policy limits blast radius | Partial (see non-goals) |
| **Advanced Tool Poisoning (ATPA) / runtime output injection** | Payload appears only in dynamic tool *output* or error strings ([CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe)) | Optional **[tool result scan](#tool-result-scan)** (`inspection.tool_results`): hidden Unicode, known injection and directive phrases, exfiltration instructions, long encoded blobs | Partial, best effort: a paraphrase gets past it |
| **Secret leakage / exfiltration through a tool call** | A model pastes a credential it read from one tool into the arguments of another, or a tool returns a secret in its result ([MCP spec, Tools security considerations](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#security-considerations)) | **`inspection.dlp`**: fixed patterns for private keys, JWTs, AWS, GitHub and GitLab tokens (optionally card and IBAN numbers) in arguments and results; block, redact or warn | Partial (known formats only; see below) |
| **Indirect prompt injection / lethal trifecta** | Untrusted data + sensitive data + an exfiltration channel in one agent session ([Simon Willison](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)) | None (architectural; address with least-privilege scoping at the agent layer) | Out of scope |

## OAuth 2.1 resource-server conformance

When `auth.type: oauth`, mcpx implements the resource-server obligations from the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization):

- **[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) audience validation**: a JWT is rejected unless its `aud` claim contains the configured `resource`. This is the spec's defense against token passthrough and confused-deputy.
- **[RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728) Protected Resource Metadata**: published at `/.well-known/oauth-protected-resource` and advertised via `WWW-Authenticate` on `401` so clients can discover the authorization server.
- **Signature and expiry**: the signature is verified against the authorization server's JWKS with RS*, PS*, ES* or EdDSA (never HMAC or `none`); `exp` is required; `iss` is checked when configured.

The gateway is the resource server only. It does not broker the authorization-code flow.

## Non-goals (by design)

mcpx does **not**:

- Guarantee that tool output is free of prompt injection. The optional [tool result scan](#tool-result-scan) matches known patterns only, with no LLM, so wording it does not know passes. Treat it as one cheap layer; the right mitigations are least-privilege scoping and breaking the lethal trifecta at the agent layer.
- Scan tool descriptions at runtime. Pinning detects changes to them, and `mcpx scan` reviews them offline.
- Detect a *first-seen* poisoned tool. Integrity pinning detects **changes** from a baseline; if a tool is malicious on first sighting, pinning will faithfully pin the malicious schema. The gateway's baseline is in memory and is lost on restart, so "first sighting" also means the first `tools/list` after each restart. `mcpx scan --baseline` keeps a baseline in a file. Pair pinning with explicit allow-lists for tools you trust.
- Prove a server safe. `mcpx scan` is a separate review aid for humans. It flags suspicious tool definitions with fixed rules, so a clean scan is not proof that a server is safe.
- Sandbox or isolate the backend MCP servers (cf. Docker MCP Gateway's container isolation). mcpx is a network gateway, not a runtime.

## Tool result scan

A `tools/call` result is text the model reads, which makes it the usual path for indirect prompt injection (a web page, ticket or file that carries hidden Unicode or instructions). With `inspection.tool_results` on, the gateway scans every `tools/call` reply on every transport (HTTP, SSE, stdio, OpenAPI):

| Mode | Effect |
|---|---|
| `off` (default) | Replies pass untouched. |
| `warn` | A flagged reply is forwarded unchanged. The audit entry gets `findings` (the rule ids) and a `reason` that names each rule and where in the reply it fired, never the matched text. |
| `enforce` | A flagged reply, or one the gateway cannot read, is replaced by a JSON-RPC error with the request's id (`502` for a `2xx` reply, the backend's status otherwise) and an audit entry with `allowed: false`. |

**What it scans.** Every string in the `result` (or `error`) object: `content[].text`, `structuredContent` (any JSON value), embedded `resource` text, `resource_link` names and descriptions, and the `message` of an `input_required` result. Long object keys are scanned too. Base64 media (image and audio `data`, binary resource `blob`) is skipped, but only when the value really is base64, so the key name cannot hide text.

**Which rules.** The [scan rules](scan-rules.md) that apply to text a tool returns: `MCPX001` hidden Unicode (tag characters, bidirectional overrides, zero-width characters; up to 8 joiners U+200C and U+200D are tolerated, because emoji sequences and some scripts use them), `MCPX002` prompt injection, `MCPX004` exfiltration instructions, `MCPX007` directive language and `MCPX008` long encoded blobs. Rules about tool definitions (`MCPX003`, `005`, `006`, `009` to `012`) do not apply: a file listing may name `~/.ssh`, and a result cannot shadow a tool.

**Limits, stated plainly.**

- It is a best-effort filter. It catches hidden Unicode, the phrases in the rules above, and long encoded blobs. It does not catch a paraphrase, another language, a homoglyph spelling, or an instruction split over several results. A clean result is not a safe result.
- Only replies to `tools/call` are scanned, and only the `result` or `error` of a JSON-RPC response. Server notifications (such as `notifications/message`), server-to-client requests (sampling, elicitation), the standalone GET stream, resumed streams and `tasks/result` are not scanned yet. A `blob` with a text, JSON or XML `mimeType` is not decoded; only a long one is flagged, as an encoded blob.
- Matching is on text with white space collapsed, invisible characters removed and text hidden in tag characters decoded, so spacing and zero-width tricks do not hide a phrase.
- Expect false positives in `enforce`: a page that quotes an injection example, or a result with a long base64 string, is flagged. Run `warn` first and read the audit log.

**Size cap and what happens when it is hit.** `inspection.max_result_scan_bytes` (default 256 KiB, never above `limits.max_response_bytes`) is the largest reply, or the largest single SSE event, that is scanned. A larger one is blocked in `enforce` mode (fail closed) and forwarded unscanned in `warn` mode, with the audit `reason` saying so. A reply the gateway cannot parse as exactly one JSON-RPC response (a batch, trailing data, duplicate or case-variant keys, invalid UTF-8, a `Content-Encoding`) gets the same treatment. An HTTP error whose body is not JSON-RPC is scanned as plain text.

**Streaming.** An SSE reply is scanned event by event as it arrives, so progress events are not held back. In `enforce` mode an event with findings is replaced by an error event carrying the request id, and the stream goes on. Events that are not responses (notifications, comments, priming events) pass.

**Cost.** On a clean 1 MiB result the scan takes about 35 ms; on text full of the words the rules look for (`system`, `user`, `must`, `http`) about 0.75 s. That is why the default cap is 256 KiB. JSON replies are read whole into memory up to the cap before they are forwarded. Measured with `go test ./internal/scan -bench AnalyzeResult` (Intel Core Ultra 7 155H).

**Response cache.** A reply is scanned before it is cached, so a blocked reply is never stored. A cache hit is served as it was stored and is not scanned again.

## Data loss prevention limits

`inspection.dlp` is a net with known holes, not a guarantee that no secret leaves. It matches **known token formats and checksummed numbers** in text. It does not catch:

- A secret in a format it has no rule for (add a `custom` rule), or one with no fixed shape, such as a password or a random string. There is no entropy rule, on purpose: it produces too many false positives to switch on by default.
- A secret that is encoded (base64, hex, URL-encoded), encrypted, compressed, reversed or otherwise changed before it is sent. Only JSON string escapes are undone. A bare JSON number is checked as its text, so a card number written in exponent form (`4.111111111111111e15`) is not reliably found, and a long integer id can match by chance.
- A secret split across several strings, several SSE events or several calls, or spelled out in words.
- A secret inside an image, audio or other binary content.
- A secret a model has paraphrased, or a value that is sensitive only in context (a name, an address, a diagnosis).
- Anything sent outside the gateway. A client or server that does not go through mcpx is not covered, and stdio server stderr and logs are not read.

It also runs only on `tools/call` arguments and their replies, and on stream replies to a `GET`; other methods (`resources/read`, `prompts/get`) are not checked. A secret the client sends as a JSON-RPC `id` is checked like any other string. Treat a finding as evidence worth acting on, and a clean result as "nothing matched".

## Hardening checklist

- Set `auth.enabled: true` together with an `auth.type` of `bearer`, `api_key` or `oauth` (prefer `oauth` with audience validation in production). Both keys are needed: `enabled: true` without a `type` is rejected at startup, and a block that sets a `type` or credentials but leaves auth off (no `enabled: true`, or `type: none`) is ignored with a warning ([details](configuration.md#authentication)).
- Use `policy.allow_tools` (allow-list) rather than only deny-lists.
- Enable `inspection.tool_integrity: enforce` and `inspection.filter_tools_list: true`.
- Consider `inspection.dlp` (`arguments: block`, `results: redact`) when tools can reach credentials.
- Enable audit logging and ship it somewhere durable. It records requests that reach the gateway; alert on `mcpx_auth_failures_total` and `mcpx_rate_limit_hits_total` for the ones rejected before it.
- Put expensive/destructive tools behind tighter per-tool rate limits.
- Terminate TLS in front of mcpx; never accept bearer tokens over plaintext.
- `/health`, `/servers` and `/metrics` need no credentials by default. Keep them off the public network, or set `ops.require_auth: true` to put them behind the gateway auth ([details](configuration.md#protecting-health-servers-and-metrics)).
- Set `cors.enabled: true` with `cors.allowed_origins` to your own origins (or to an empty list if no browser should reach the gateway). A request with any other `Origin` then gets `403`, which blocks cross-origin pages, including most DNS-rebinding requests ([details](configuration.md#origin-check-dns-rebinding)). The default allows any origin and does no Origin check. A rebound page can omit `Origin` on a GET, so mcpx also checks `Host`: on a loopback listen address only `localhost`, `127.0.0.1` and `[::1]` are answered unless you set `allowed_hosts` ([details](configuration.md#host-check-dns-rebinding)). Set `allowed_hosts` on a gateway that listens on all interfaces. mcpx warns at startup and on reload when auth is off (no `auth` block, `enabled: false` or `type: none`) and no Host check is active.

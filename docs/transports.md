# Transports and size limits

mcpx talks to a backend over one of four transports: `http` (the default), `sse` (an alias for `http`; event streams are detected per response), `stdio` and `openapi`. This page covers streaming, the size limits, and the two transports that need their own settings.

## Streaming (SSE)

MCP Streamable HTTP responses (`Content-Type: text/event-stream`) stream through the gateway unbuffered. Events reach the client as the backend emits them, and a stream may outlive the server's write timeout. Auth, policy and rate limiting apply to the request as usual. Methods other than `tools/list` always stream.

### Inspecting `tools/list` when inspection is on

Pinning and list filtering only work if the gateway sees the whole `tools/list` reply, so a streaming reply must not be able to bypass them.

- The gateway rewrites `Accept` on `tools/list` requests to ask for JSON.
- If a backend answers with an event stream anyway, the gateway reads it as it arrives and inspects the first JSON-RPC response whose id matches the request. The first match wins and reading stops there, so a stream that stays open does not hold the request.
- What the client receives is always re-encoded from the filtered result.

Anything the gateway cannot inspect fails closed:

- a `Content-Encoding` other than `identity`
- a status other than `200`
- a body over 16 MiB, or one that is not complete within `inspection.tools_list_timeout` (which also bounds reading a `tools/call` reply when `inspection.tool_results` is on) after the response headers arrive (default `30s`; `0` or unset means `30s`; a negative value is rejected)
- a body that is not exactly one JSON-RPC response: a batch, trailing data, a missing `result`, `tools` that is not an array, invalid UTF-8, or duplicate or case-variant keys
- a JSON reply whose id does not match the request
- a server-to-client request inside a `tools/list` stream (blocked at once)
- a stdio `tools/list` reply that fails inspection (blocked with `502`)

The client gets a JSON-RPC error with its request id: `502` for a `2xx` reply. A non-`2xx` reply keeps its status and headers, and passes as is when its body is a plain JSON-RPC error. One audit entry records the block.

### Request bodies when inspection is on

Request bodies must be exactly one strictly parsed JSON-RPC message. These are rejected with `400`: batches, a byte order mark, trailing data, invalid UTF-8, duplicate keys, case-variant `jsonrpc`/`id`/`method`/`params` keys, and ids such as `1e999` or longer than 64 characters. A null request id is also rejected with `400` when a policy or inspection is on.

`tools/call` params with duplicate or case-variant `name` or `arguments` keys, or a duplicate key at any depth inside params, are rejected with `400` always, with or without inspection or a policy.

### Request headers

MCP `2026-07-28` has clients repeat the method in an `Mcp-Method` header and the tool, prompt or resource in `Mcp-Name`, so that proxies can route without reading the body. mcpx always decides on the body, and compares the headers with it on every request, with or without a policy:

- `Mcp-Method` must equal `method`. `Mcp-Name` must equal `params.name` for `tools/call` and `prompts/get`, or `params.uri` for `resources/read`. On other methods `Mcp-Name` is ignored. Values are case-sensitive.
- An `Mcp-Name` of the form `=?base64?...?=` is decoded first.
- On a mismatch, or a value that can't be decoded, the request gets `400` with JSON-RPC error code `-32020` and an audit entry. It never reaches the server.
- A missing header is accepted, so older clients keep working. The exception is a request (a message with an `id`) whose `MCP-Protocol-Version` header is `2026-07-28` or later: that version requires the headers. It does not say whether notifications need them, so there a missing one is accepted.
- If a header is repeated, or also sent with underscores (`Mcp_Name`), every value must match.

When either header is present or required, the body is also parsed as strictly as it is with a policy, so a body that could be read in two ways is refused. `Mcp-Param-*` headers are passed on and not compared.

## Timeouts

`request_timeout` is set per server and says how long the gateway waits for that server's reply to one request. Unset or `0` means `30s`; a negative value is a config error. A reload applies a changed value to the next request.

- `stdio`: a call with no reply in that time, counted from when the request has been written to the server, fails with a `502` JSON-RPC error. The same value limits a stalled write (see [Stdio Transport](#stdio-transport-local-mcp-servers)).
- `openapi`: it bounds the call to the REST API. A timeout is a backend failure (`502`).
- `http` and `sse`: the backend has that long to answer. The time counts from when the gateway forwards the request, so it includes connecting to the backend. What it covers depends on the reply:
  - An event stream (`Content-Type: text/event-stream`) only has to start in time, which means the backend has to send its response headers. After that `request_timeout` is over: a stream that has started is never cut by it, however long it stays open.
  - Any other reply has to arrive whole in that time: headers and body. That is a plain JSON reply, and also any other content type, including one a backend sends in parts such as `application/x-ndjson`. Only `text/event-stream` is treated as a stream, which is the only way MCP's Streamable HTTP transport streams.

  When no headers have come in time, or headers but no byte of the body, the gateway drops the backend request and answers `502` with a JSON-RPC error that carries the request id: `no reply from server "<name>" within <time> (request_timeout)`, or `reply from server "<name>" was not complete within <time> (request_timeout)`. A request that is not a JSON-RPC message (a `GET` that opens a stream) gets the same message in the plain error envelope. When a body stops in the middle, the status line has usually gone to the client already, so the gateway can only close the connection; the client sees a reply that was cut off. Where the gateway reads the whole reply before it writes anything and blocks what it cannot check, the client gets a `502` instead: with `inspection.dlp` checking results, with `inspection.tool_results: enforce`, and for a `tools/list` reply with pinning or list filtering. With `inspection.tool_results: warn` nothing is blocked, so the client gets the part that arrived and then the cut connection. Each of these counts as a backend failure for the circuit breaker, once per request.

  The time is a total, not the longest pause: every wait for the backend during one request is added up, from forwarding the request to the last byte of the body. A body that keeps arriving in small parts is cut once those waits add up to `request_timeout`, even if no single pause was long. Only waiting for the backend counts. Time the gateway spends writing a large reply to a client that reads slowly does not, so a slow client is not counted against the backend.

  For the circuit breaker, a reply that is not a stream counts as a success when its body has been read to the end, not when its headers arrive. The request that tests a half-open circuit is the exception: it counts as a success once the first byte of the body is in (or the body is empty), so a client that reads slowly cannot keep the circuit from closing. If its body then stalls or is cut for its size, the circuit opens again at once. If the body breaks off before its first byte, the test has failed and the circuit stays open; that includes a client that leaves after the backend's headers and before the first byte. A success that comes late, at the end of a body, only clears the failure count of a closed circuit; it does not close one that has opened in the meantime. In a closed circuit, a body that breaks off for another reason counts neither as a failure nor as a success: the client left in the middle of the body, the backend reset the connection after its headers, or a read for inspection gave up at `inspection.tools_list_timeout` before `request_timeout` was used up. For a client that leaves, the gateway cannot tell a good reply that was abandoned from a stalled one the client gave up on, so it counts neither. One consequence: a good reply that its client abandons does not clear the failure count.

  A backend that sends nothing, not even headers, until a slow tool has finished needs a `request_timeout` longer than its slowest call. This holds whether it then answers with JSON or with a stream.

The gateway's HTTP server gives every request 60 seconds, counted from when the request headers were read, to finish writing its reply. A reply that was not written by then is lost: the connection is closed and the client gets nothing. So that a larger `request_timeout` can work, the gateway moves this deadline for a request once it has passed authentication, rate limiting and policy:

- The time a request may need is its server's `request_timeout`, plus 30 seconds to write the reply. For an `http`, `sse` or `openapi` server, `inspection.tools_list_timeout` is added for a `tools/list` request when pinning or list filtering is on, and for a `tools/call` request when `inspection.tool_results` is on, because the gateway reads those replies whole before it writes anything.
- If that is more than 60 seconds, the deadline for this request becomes that long from now. With `request_timeout: 90s` a reply has 120 seconds.
- If it is 60 seconds or less, nothing changes (one exception: the waiting request described below). With the default `request_timeout` that is every request (`30s` + 30 seconds), except the inspected replies above, which get 90 seconds with the default `inspection.tools_list_timeout` of `30s`.
- Requests the gateway refuses before that point (`401`, `403`, `429`, unknown server) and the `/health`, `/metrics` and `/servers` endpoints always keep the 60 seconds.
- The deadline moves as soon as the request is let through, before the response cache and the circuit breaker are looked at. So a reply served from the cache, and a `503` because the server's circuit is open, have the longer deadline too, although they are written at once.

A request for a cached tool can wait for another request that is already making the same call. If that request brings back nothing to share, the waiting one calls the server itself, and its time starts again at that moment. For an `http` or `sse` server that moment is when the reply is known not to be cacheable (it is an event stream, has a status other than `200`, grows past `cache.max_body_bytes`, has no `Content-Length`, or is still arriving about 100ms after its first part; see [Response Caching](configuration.md#response-caching)), not when the other request has finished writing it to its client. The deadline then becomes the full time from that moment, whenever that is later than the deadline the request already has. This also happens when the time is 60 seconds or less, because the wait has used up part of the server's 60 seconds. Such a request can hold its connection for the wait plus its own time. For a `stdio` or `openapi` server the wait is at most `request_timeout`, so with the defaults a client that reads slowly can hold such a connection for up to 90 seconds (30 seconds of waiting plus 60), where it was 60 before.

A waiting request that is handed the other request's reply does not call the server, and keeps the deadline it has. For an `http` or `sse` server that deadline now covers the backend's part of the wait: a reply is only shared when the other request received it whole from the backend, which takes at most `request_timeout`, and the waiting request arrived later than the other one, with a deadline of at least `request_timeout` plus 30 seconds. The reply is handed over as soon as the other request has it whole, before that request writes it to its own client. So a client that reads its reply slowly, or stops reading, does not keep the waiting request waiting.

A request that sends `Accept: text/event-stream` and is forwarded to an `http`, `sse` or `openapi` server has its write deadline removed at that point, as before, so a stream can stay open. MCP clients send that header on every request. A request that is not forwarded keeps its deadline whatever it accepts: one answered from the response cache, or refused with `503` for an open circuit. A `stdio` server never streams, so its requests always have a deadline.

With `inspection.dlp` checking results, the gateway also reads a plain JSON `tools/call` reply from an `http` or `sse` server whole before it writes it. No time is added for that read, and none is needed: `request_timeout` covers the whole of such a reply. The same holds for the replies read whole for `inspection.tool_results`, pinning and list filtering: `inspection.tools_list_timeout` still limits those reads, counted from the response headers, but for a plain reply from an `http` or `sse` server `request_timeout` now ends them first if it is used up.

The deadline counts `request_timeout` once. A `stdio` call that also spent a long time writing a large request to a server that reads slowly, or waiting behind such a write, can take longer than that, and its reply can then still be lost.

A larger `request_timeout` also means a client that reads its reply slowly can hold a connection for that much longer. Only requests that were let through get the longer deadline.

### Shutdown

On `SIGINT` or `SIGTERM` the gateway stops accepting connections and gives open requests 9 seconds to finish. A request that finishes in that time gets its answer as usual. After 9 seconds the gateway ends the ones that are still open: a call that is still waiting for a backend is answered with `502`, and an open event stream is closed at about that moment. The HTTP server has finished shutting down within 10 seconds of the signal. After that the gateway stops its `stdio` servers, flushes traces and closes the audit log, which can add a few seconds before the process exits.

## Size limits

A broken or malicious backend can send a huge `tools/list` or an event that never ends. A client can send a huge body. The `limits:` block caps what the gateway accepts from both. Unset or `0` means the default; a negative value or one above 1 GiB is a config error, and a limit cannot be switched off.

| Field | Default | Caps |
|---|---|---|
| `max_tools_list_bytes` | 16 MiB | one `tools/list` reply |
| `max_tools_per_server` | 10000 | tools in one `tools/list` reply (needs `inspection.tool_integrity` or `filter_tools_list`, since the gateway only parses the list then) |
| `max_response_bytes` | 64 MiB | any other non-streaming reply body |
| `max_sse_event_bytes` | 16 MiB | one server-sent event; the stream itself may run as long as it likes |
| `max_request_bytes` | 4 MiB | one client request body (see [Request bodies](#request-bodies)) |

What happens on a breach:

- A reply that declares a `Content-Length` over the limit, an inspected `tools/list` that is too big or has too many tools, and a stdio reply over the limit are replaced by a JSON-RPC error with the request id (`502` for a `2xx` reply).
- A body of unknown length is already being sent when it goes over, so it is cut off at the limit and the connection is closed. The client sees an incomplete reply.
- An event stream is cut the same way. The bytes of the oversized event up to the limit have already been forwarded; what stops the client from acting on it is the missing blank line that ends an event, so an event cut midway is never dispatched. An event of exactly the limit (terminator included) passes; one byte more is cut.
- Sizes count decoded bytes. The gateway lets its HTTP client negotiate gzip with the backend and decode it (the client's own `Accept-Encoding` is not forwarded), so compression cannot hide a large reply. A backend that sends a `Content-Encoding` it was not asked for cannot be measured, and its reply is refused with a `502`.
- Every breach writes an audit entry with `allowed: false` and a reason that names the limit, and counts as a failure for the circuit breaker.
- A stdio backend that sends a line over the limit is stopped and started again on the next call. The line is never parsed, so the gateway can only tell which call it answered when one call is in flight; with several in flight, all of them fail with an error that says so. The line cap is the larger of `max_response_bytes` and `max_tools_list_bytes` (64 MiB by default), and the reply is then checked against the limit for its method.
- `max_tools_per_server` is not enforced without inspection. The gateway logs a warning at startup when it is set and inspection is off.
- `mcpx scan` always uses the default limits. They cannot be configured for it, and a `limits:` block in `mcpx.yaml` does not affect it. A server that breaks one is reported as not checked, never as clean.

### Request bodies

`max_request_bytes` applies to every request to `/mcp/<server>`, whatever the transport (HTTP, SSE, stdio, OpenAPI), with policy and inspection on or off.

- A body of exactly the limit is allowed. One byte more is refused with `413`: a JSON-RPC error with a `null` id (the body is not read far enough to find the id) whose message starts with the reason code `request_too_large`. The audit entry has `allowed: false` and the same reason.
- A declared `Content-Length` over the limit is refused without reading the body. A body with no length (chunked) is read up to the limit plus one byte, then refused.
- An oversized body is never forwarded, not even in part, and the connection is closed.
- The check runs after authentication and the global rate limiter, and before the per-tool rate limiter. So a request over the global rate limit gets `429` without its body being read, an oversized request still costs one global token (repeated ones get `429`), and it never reaches the per-tool limiter, which needs the parsed body.
- The gateway never decompresses a request body, so the limit counts bytes on the wire. A backend that decodes a `Content-Encoding` itself sees the decoded size, which the gateway cannot bound. With policy or inspection on, a compressed body is not valid JSON and is refused.

The default is 4 MiB. MCP tool calls carry small JSON arguments. Raise the limit if your tools take base64 files or images.

The OpenAPI transport keeps its own `max_response_bytes` (per server, under `openapi:`).

## Stdio Transport (Local MCP Servers)

Most real-world MCP servers are local processes spoken to over stdin/stdout (`npx ...`, `uvx ...`). With `transport: stdio` the gateway spawns the server itself and bridges HTTP JSON-RPC onto it - so auth, policies, rate limiting, audit logging, tool integrity pinning, and list filtering all apply to local servers exactly as they do to HTTP backends.

```yaml
servers:
  - name: filesystem
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/data"]
    env:                    # extra environment for the child
      LOG_LEVEL: info
    inherit_env: false      # optional: child gets only PATH, HOME and env (see below)
    workdir: /data          # optional working directory
    request_timeout: 30s    # reply deadline, and stalled-write limit (default 30s)
    policy:
      allow_tools: [read_file, list_directory]
```

One shared child process serves all gateway clients: it is spawned lazily on first request, respawned (with backoff) if it crashes, and retired when its spawn settings change or its config entry disappears. Request IDs are rewritten internally so concurrent clients never collide, and the MCP `initialize` handshake is cached - later clients get the cached result, and the handshake is replayed automatically after a respawn so existing sessions keep working. Children survive config hot-reloads that leave their spawn settings untouched: the process keeps running and calls in flight on it complete. The spawn settings are `command`, `args`, `env`, `inherit_env`, `env_allow`, `workdir` and `request_timeout`. A reload that changes one of them restarts that server only. The old process has its stdin closed, so a call still in flight on it gets a `502` if the server exits before it replies. A change to the server's `policy` applies to the next request without a restart. The reply size cap is also part of how a child is run. It is the larger of `limits.max_response_bytes` and `limits.max_tools_list_bytes`, and a reload that changes that larger value restarts every stdio server; changing the smaller limit without moving the cap does not. A graceful gateway shutdown closes their stdin (killing only those that linger). It also waits for a child that a reload just retired, so a shutdown right after a reload does not leave the old process running.

`request_timeout` is how long the gateway waits for the reply once the request has been written to the server. It also limits a stalled write: while a request is being written, the server must accept at least 16 KiB of input per `request_timeout`. If it does not, the gateway kills it and the caller gets a `502`. Killing the server also fails the other calls in flight to it, and a later request starts a fresh one. A server that reads slowly but keeps to that rate is not killed, so one call can take up to the write time plus `request_timeout`. The `/health` probe does not wait for a write in progress. It does still wait while a server that was just restarted replays its `initialize` handshake, which can take up to 10 seconds for the server's reply. Other requests to the same server do wait behind a write in progress, for at most `request_timeout`, but one whose client disconnects stops waiting at once and sends nothing to the server. Notifications (requests without an id) keep waiting even if their client disconnects. When the write ends with the server being stopped, the next request in line starts a fresh server; if the server was started less than a second before, it fails instead, with the reason the server was stopped. If the client of the request being written disconnects before the whole request is written, the gateway stops the server straight away, the same as for a stalled write, because the server has only part of the request: the other calls in flight to it fail too, and a later request starts a fresh one. A client that disconnects after its request was written whole, while it waits for the reply, does not stop the server. (A disconnect in the instant between the last part of the request going out and the gateway marking the write finished still stops it.)

By default the child inherits the gateway's whole environment, including the gateway token and credentials meant for other servers. Set `inherit_env: false` to give it only `PATH`, `HOME`, the names in `env_allow` and its own `env`. Details in [Configuration](configuration.md#stdio-child-environment).

Notifications return `202 Accepted` (mirroring the Streamable HTTP spec). Server-initiated messages (sampling, log notifications) are dropped with a log line - there is no single addressable client on a shared gateway.

## OpenAPI → MCP (Any REST API, No MCP Server Needed)

Most products don't have an MCP server. They have a REST API. With `transport: openapi`, point mcpx at the API's OpenAPI 3.x spec and every operation becomes an MCP tool, with the whole gateway around it: auth, policies, argument rules, rate limiting, caching, circuit breaking, audit logs and metrics. You write no server code.

```yaml
servers:
  - name: notes
    transport: openapi
    url: https://api.example.com/v1        # optional: defaults to the spec's servers[0]
    headers:
      Authorization: "Bearer ${env:NOTES_API_TOKEN}"   # sent to the API; clients never see it
    request_timeout: 10s
    openapi:
      spec: specs/notes.openapi.yaml       # JSON or YAML: a path relative to the config file, or an http(s):// URL
      methods: [GET, POST]                 # optional: e.g. [GET] for a read-only view
      include_operations: ["list*", "get*", createNote]   # optional globs on tool name / operationId
      exclude_tags: [admin]                # optional (also include_tags, exclude_operations)
      max_response_bytes: 1048576          # optional (default 1 MiB)
      allow_http_spec: false               # optional: allow a plain-http spec URL on a non-loopback host
      allow_internal_redirects: false      # optional: let a spec URL redirect to an internal address on another host
    policy:
      tool_rules:
        createNote:
          args:
            title: { required: true, regex: "^.{1,80}$" }
```

How operations map to tools:

- **Name** comes from the `operationId`, or `method_path` (e.g. `get_notes_id`) when there is none. Policies, argument rules and cache rules refer to these names.
- **Arguments:** path, query and header parameters become arguments. An object JSON request body is flattened into top-level arguments, so **argument rules can constrain body fields** like an amount or a recipient. Any other body is a single `body` argument. Local `$ref`s are inlined, recursive schemas are cut off safely, and OpenAPI 3.0 schema keywords (`nullable`, boolean `exclusiveMinimum`/`exclusiveMaximum`) are converted to the JSON Schema 2020-12 form MCP clients expect.
- **Annotations:** HTTP semantics become MCP annotations. `GET` is `readOnlyHint`, and `DELETE`/`PUT` are `destructiveHint`, so clients can tell a lookup from a destructive call.
- **Errors:** a `4xx` response comes back as a tool result with `isError`, so the model can fix its arguments. An unreachable API, a timeout or a `5xx` is a backend failure (`502`) that counts toward the circuit breaker.

The integration is hardened in a few ways:

- Path parameters are escaped into a single segment (`../` can't reach another endpoint).
- Injected headers always override tool arguments.
- Redirects to another host are not followed, so credentials can't leak.
- Unknown arguments are rejected instead of silently dropped.
- The client's own `Authorization` header is never forwarded.

Try it locally with the bundled demo API:

```bash
go run ./examples/mock-rest &              # in-memory notes API on :3002
go run ./cmd/mcpx -c examples/openapi.yaml
curl -s localhost:8080/mcp/notes -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
```

The spec can also be fetched from a URL (`spec: https://api.example.com/openapi.json`), so the gateway follows the API's published spec instead of a copy that drifts. The fetch:

- needs a `200` response within 30 seconds and rejects specs over 16 MiB
- verifies TLS against the system trust store and refuses redirects from `https` to `http`
- refuses plain `http` unless the host is `localhost` or a loopback IP literal, on the first request and on every redirect, and never sends a plain-`http` fetch through `HTTP_PROXY`. The spec defines the tool names and descriptions your MCP clients trust, so an unencrypted fetch lets anyone on the network path inject instructions into them. To accept that risk on a network you control, set `allow_http_spec: true` under `openapi`
- refuses a redirect to another host that is an internal address. The blocked ranges are loopback (and `localhost` names), private networks (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), link-local (`169.254/16`, which holds the cloud metadata address `169.254.169.254`, and `fe80::/10`), `0/8`, shared address space `100.64/10`, benchmarking `198.18/15`, documentation, multicast and reserved ranges, Teredo `2001::/32`, and IPv4 written inside IPv6 (IPv4-mapped `::ffff:127.0.0.1`, IPv4-compatible, IPv4-translated, NAT64 `64:ff9b::/96` and 6to4 `2002::/16`). A name that resolves to any internal address is refused, and every address is checked again just before connecting, so a second DNS answer can't swap one in. The redirect target is chosen by whoever controls the spec host, so without this check that host could make the gateway send requests into your network (SSRF). Redirects to the host in `spec` itself, on any port, are always followed, and configured proxies are always reachable. When a redirect goes through an HTTP proxy, the proxy resolves the name, so mcpx only checks IP literals and `localhost` names for it. Tools that answer DNS with fake addresses in `198.18/15` (fake-IP mode in some proxy clients) will see redirects refused. If an internal spec host redirects to another internal host on purpose, set `allow_internal_redirects: true` under `openapi`
- sends no credentials (a URL with `user:pass@` is rejected), so a spec that needs auth to download must be saved to a file for now
- keeps the query string out of errors and logs (the URL path is shown, so don't put tokens in it)

Because tool calls carry your injected `headers`, a fetched spec only picks the base URL when that's safe. The spec's `servers[0]` must be on the same host as the spec URL, and it must not downgrade `https` to `http`. A relative `servers[0].url` (like `/v1`) is resolved against the configured spec URL, and a spec with no `servers` uses the spec's own host, as OpenAPI specifies. When `headers` are set, that implied base is not trusted: the spec must name an absolute `servers` url, or you set `url`. A spec fetched over plain `http` can't choose the base URL at all when `headers` are set. Otherwise, set `url` explicitly. `mcpx scan` never fetches spec URLs.

The spec is re-read (or re-fetched) on every config reload (`SIGHUP`), and a broken or unreachable spec rejects the reload while the running config stays in place. A spec URL that can't be reached at startup stops the gateway from starting. Only OpenAPI 3.x is supported. Convert Swagger 2.0 specs first, for example with `swagger2openapi`.

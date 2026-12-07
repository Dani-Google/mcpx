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

One shared child process serves all gateway clients: it is spawned lazily on first request, respawned (with backoff) if it crashes, and retired when its spawn settings change or its config entry disappears. Request IDs are rewritten internally so concurrent clients never collide, and the MCP `initialize` handshake is cached - later clients get the cached result, and the handshake is replayed automatically after a respawn so existing sessions keep working. Children survive config hot-reloads that leave their spawn settings untouched: the process keeps running and calls in flight on it complete. The spawn settings are `command`, `args`, `env`, `inherit_env`, `env_allow`, `workdir` and `request_timeout`. A reload that changes one of them restarts that server only. The old process has its stdin closed, so a call still in flight on it gets a `502` if the server exits before it replies. A change to the server's `policy` applies to the next request without a restart. The reply size cap is also part of how a child is run. It is the larger of `limits.max_response_bytes` and `limits.max_tools_list_bytes`, and a reload that changes that larger value restarts every stdio server; changing the smaller limit without moving the cap does not. A graceful gateway shutdown closes their stdin (killing only those that linger).

`request_timeout` is how long the gateway waits for the reply once the request has been written to the server. It also limits a stalled write: while a request is being written, the server must accept at least 16 KiB of input per `request_timeout`. If it does not, the gateway kills it and the caller gets a `502`. Killing the server also fails the other calls in flight to it, and a later request starts a fresh one. A server that reads slowly but keeps to that rate is not killed, so one call can take up to the write time plus `request_timeout`. While a write is stalled, other requests to the same server and its `/health` probe wait behind it, for at most `request_timeout`, and a client that disconnects is not noticed until the write ends.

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

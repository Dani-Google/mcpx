# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add two config rules that read only the server entry, so they also fire for servers that failed to start or were skipped: `unpinned-package` (MCPX014, medium) for stdio servers started through `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run` or `docker run` without an exact version, and `insecure-transport` (MCPX015, medium, high when the entry sets `headers`) for remote servers reached over plain `http://` to a non-loopback host. Header and env values never appear in a finding. (#214)
- Add a high-severity `unsafe-tool-name` rule (MCPX013) to detect tool names containing path traversal, path separators, control characters, mixed-script look-alikes, or fullwidth letters and digits.

### Changed

- **Behaviour change: `request_timeout` now applies to `http` and `sse` servers, with the same `30s` default as `stdio` and `openapi`.** Before, the gateway waited for these backends without any limit. Now a call whose backend has not sent its response headers after 30 seconds fails with `502`, and a reply that is not an event stream has to arrive whole in that time: a plain JSON reply, and any other content type too, including one sent in parts such as `application/x-ndjson`. The 30 seconds are the total time the gateway waits for the backend during the request, not the longest pause, so a body that keeps arriving in small parts is cut as well once the waits add up. **If an `http` or `sse` server has tools that take longer than 30 seconds, set `request_timeout` on that server to more than its slowest call.** An event stream only has to start in that time; once its headers are in, it is not limited. (#182)
- A graceful shutdown (`SIGINT`, `SIGTERM`) now ends the requests that are still open 9 seconds after the signal: a call still waiting for a backend is answered with `502`, and an open event stream is closed at about that moment. A request that finishes within the 9 seconds gets its answer as before. The HTTP server has finished within 10 seconds of the signal; stopping `stdio` servers and flushing traces and the audit log come after that and can add a few seconds. Before, requests still open kept the HTTP server waiting for its full 10 seconds, and were then dropped without an answer. (#182)
- **Behaviour change:** the default CORS lists now cover a browser client of the MCP Streamable HTTP transport ([spec 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)). Default `allowed_methods` is `GET, POST, DELETE, OPTIONS` (was `GET, POST, OPTIONS`); `DELETE` ends a session. Default `allowed_headers` is `Content-Type, Authorization, X-API-Key, X-Request-ID, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID` (the last four are new); a client must send `MCP-Protocol-Version` on every request after `initialize`, so a browser client was blocked without it. The [2026-07-28 revision](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) also has the client send `Mcp-Method` on every request and `Mcp-Name` on `tools/call`, `resources/read` and `prompts/get`, so both are in the default list too. This applies wherever the defaults are used: no `cors` block, `enabled: false`, or a list left out under `enabled: true`. A list you set in `mcpx.yaml` is not changed (#178).
- **Behaviour change:** every CORS reply on `/mcp/` now carries `Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate`, so page JavaScript can read the session id from the `initialize` reply and the OAuth challenge from a `401` response that mcpx itself sends (a backend's own challenge is not exposed, see Fixed). The header is fixed and has no config field (#178, #223).
- **Behaviour change:** with `cors.enabled: true`, a blank entry in `cors.allowed_methods` or `cors.allowed_headers` (`""` or only spaces) now fails the config load with the field named, for example `cors.allowed_headers[1]: entry is empty`. Before, it was sent as an empty header value or a dangling comma. Entries are also trimmed before they are sent (#178).
- Removed the unused internal `audit.Logger.LogJSON` helper. It wrote to stdout even with `audit.output: file` and dropped JSON encoding errors. Nothing in mcpx called it, so the audit log is unchanged: every entry still goes through one writer, the one `audit.output` picks. (#177)
- The release workflows (`release.yml`, `release-check.yml`) now check out with `persist-credentials: false`, like the other workflows, so the job's `GITHUB_TOKEN` is no longer left in `.git/config` for later steps to read. Nothing in the release needs git credentials: GoReleaser publishes through the API.

### Fixed

- **Behaviour change:** a backend's own `Access-Control-*` response headers are now dropped on `/mcp/`, so the gateway is the only source of CORS headers (before, a backend's `Access-Control-Allow-Origin` was added to the gateway's). A `WWW-Authenticate` header from a backend is still passed to the client, but the reply no longer lists it in `Access-Control-Expose-Headers`, so page JavaScript cannot read it; the gateway's own OAuth challenge stays readable. This also holds for a backend `103 Early Hints` reply: its `Access-Control-*` headers are dropped and the gateway's own stay on the final reply. (#248)
- `mcpx scan` no longer prints secrets from server args, URLs or the command. In the text report, the JSON `servers` section, error messages (a failed connection used to print the whole URL) and the target stored in a `--baseline` file, the value of a name that looks secret becomes `REDACTED` (`-e GITHUB_TOKEN=...`, `--api-key=...`, `--token ...`, the whole value of an `Authorization` or `Cookie` header, `{"token":"..."}` (also an array or object value), curl-style `-u user:password` (only when the command is curl, wget, http, https or xh; `--proxy-user` always), `Password=...;`), and in a URL the password, every query value and the fragment do too. Host, path and parameter names stay. An existing baseline entry is rewritten with the masked target on the next run. Not masked: a secret in a URL path, a bare positional token, an argument whose name gives no hint, and a value that starts with a dash after a secret flag. The lines a server writes to stderr or stdout and the secret-named env and header values are masked on a best-effort basis, also with `-v`. `--emit-config` still copies args and URLs as written. (#247)
- The `mcpx scan` docs now say that it starts every stdio server it lists and connects to every http server, to read their tools. (#247)
- With `cache.purge_on_reload: true`, a reply to a call that was still running under the old config when a reload happened is no longer stored in the cache, and a call under the new config no longer waits for that call to share its reply. Before, the cache was emptied before the new config took over, so such a reply could be stored right after and then served under the new config, for example without the redaction that a reload turning on `inspection.dlp.results: redact` asked for. The call itself still gets its reply. (#245)
- A reload whose audit log can't be opened is now rejected: the running config and its audit log stay in use. Before, the reload went through, the working audit log was closed, and calls were no longer audited. At startup mcpx still logs the error and serves without an audit log. (#246)
- The `mcpx gateway starting` line now reports the audit logger that is actually running, so it says `audit=false` when the audit log could not be opened at startup instead of repeating the enabled setting from the config (#257).
- A reload whose gateway can't be built is now treated as a failed reload: the running config keeps serving, no `stdio` server is stopped or replaced, and the log says that the reload failed and why. Before, mcpx logged `config reloaded` right after the error, answered `503` on `/mcp/` until the next good reload, and could already have stopped the `stdio` servers whose settings changed. This needs a file to disappear between the config check and the build (a `ca_file` being rotated, for example). When `-watch` picked up the edit, it now also tries such a config again instead of waiting for the next edit. (#205)
- Fix OAuth discovery for browser clients by exposing `WWW-Authenticate` and applying CORS handling to the protected resource metadata endpoint, including preflight requests (#223).
- `mcpx scan` names the mcpx config file in parse and validation errors. (#199)
- A stdio server's `/health` probe no longer waits behind a request that is stuck being written to that server, and a client that disconnects is noticed during such a write. Before, the write held the client's lock, so with a long `request_timeout` (say `10m` for slow tools) `/health` and every other request to that server could hang for the full time, and a client that left was not noticed until the write ended. Now `/health` no longer waits for a write in progress (it can still wait up to 10 seconds while a server that was just restarted replays its `initialize` handshake). Other requests still queue behind the write, but one whose client disconnects stops waiting and sends nothing; notifications keep waiting even if their client disconnects. When the write ends with the server stopped, the next request in line starts a fresh server, or, within a second of the last start, fails with the reason the server was stopped; before, it failed with `file already closed`, also after a stalled write. If the client of the request being written disconnects before the whole request is written, the server is stopped at once, as for a stalled write, since it has only part of the request: the other calls in flight to it fail too, and a later request starts a fresh one. A client that disconnects after its request was written whole does not stop the server, apart from a disconnect in the instant between the last part going out and the write being marked finished. (#188)
- A graceful shutdown no longer leaves a `stdio` server running when it comes within 3 seconds of a reload that changed or removed that server. The old process was stopped in the background, and shutdown did not wait for it, so a server that ignores its stdin closing kept running after mcpx exited. Shutdown now waits for it, killing it if it is still running 3 seconds after its stdin was closed. (#204)
- An `http` or `sse` backend that accepts a request and never answers no longer holds the request open for as long as the client waits. `request_timeout` was accepted on these servers and ignored; only `stdio` and `openapi` servers used it. Now the backend has `request_timeout` (default `30s`) to answer, counted from when the gateway forwards the request. An event stream has to start in that time (send its response headers) and is not limited after that. Any other reply has to arrive whole, headers and body, whatever its content type; the time is the total the gateway waits for the backend, and the time it spends writing to a slow client does not count. When no headers have come, or headers and no body, the gateway drops the backend request and answers `502` with a JSON-RPC error that carries the request id: `upstream error: no reply from server "<name>" within <time> (request_timeout)`. A request that is not a JSON-RPC message, such as a `GET` that opens a stream, gets the same message in the plain error envelope. A body that stops in the middle, after the status line went to the client, ends with the connection closed. Each of these counts once as a backend failure for the circuit breaker, and a reply that is not a stream now counts as a success only when its body has been read to the end, so a backend that always stalls after its headers, or whose replies are always cut for their size, opens the circuit. (The request that tests a half-open circuit still counts as a success once the first byte of its body is in, so a client that reads slowly cannot keep the circuit from closing; if its body then stalls or is cut for its size, the circuit opens again at once. A reply that is both a `5xx` and stalled or too large counts as one failure.) With the response cache on, this also fixes a lost reply: a request that waited for another request making the same call could be handed that reply after its own write deadline had passed, and got an empty reply; a shared reply now always comes from a call whose backend answered inside `request_timeout`. (A request that handed its reply on only after writing it to a client that reads slowly could still make the waiting one late; that is fixed in #224, below.) And a graceful shutdown with such a request open no longer runs into its 10 second limit. See [Timeouts](docs/transports.md#timeouts). (#182)
- With the response cache on, a client that reads its reply slowly, or stops reading, no longer holds up other clients that make the same call. When several requests make the same cacheable call at once, one of them calls the server and the others wait for it. They were let go only after that first request had written its reply to its own client, so they waited for that client too, although the server had answered, and could run into their own timeouts. Now they are handed the reply as soon as the gateway has it whole, before it is written to the first client, and it is in the cache from that moment. This holds for all four transports: `http`, `sse` and `openapi` servers share one path and `stdio` has its own. Only a reply that is cached is shared. If the reply is one that is never cached, the waiting requests are let go as soon as that is known and each calls the server itself, as before. That covers an event stream, a status other than `200`, a body over `cache.max_body_bytes`, and also any reply the gateway starts passing on before it has it whole: one sent without a `Content-Length`, or one whose body is still arriving about 100ms after its first part. These were never cached before either; the [Response Caching](docs/configuration.md#response-caching) list now says so. Such a reply is still passed on as it arrives and is not held in memory. What is shared and cached has not changed: it is the reply the first client is sent, after `inspection.dlp` has redacted it, and a reply that `inspection.dlp` or `inspection.tool_results` blocked is not shared. (#224)
- A `103 Early Hints` from a server before its reply to a cached tool no longer replaces the reply's status. The `103` is passed on, and the reply that follows keeps its own status and is cached or not by that. Before, a `404` after a `103` reached the client as `200`, and a `200` after a `103` was never cached. (#226)
- `cors` with `enabled: true` and only `allowed_origins` set now answers preflight with the default methods and headers, as the docs say. Before, `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` were sent empty, so a browser refused every POST from the allowed origin. `allowed_methods` and `allowed_headers` now each fall back to the default when left out or empty; a list you set is used as is. The origin check is unchanged (#178).
- A reply that takes longer than 60 seconds is no longer dropped when the server's `request_timeout` allows the wait. The gateway's HTTP server gives each request 60 seconds to finish writing its reply, counted from when the request arrived. A reply that came later was thrown away and the client got an empty reply, so a `request_timeout` above 60s could not work for `stdio` and `openapi` servers, and a slow `http` backend lost its reply too unless the client sent `Accept: text/event-stream`. Now, once a request has passed authentication, rate limiting and policy, the gateway works out how long it may take: the server's `request_timeout` (default `30s`), plus 30 seconds to write the reply, plus `inspection.tools_list_timeout` for a reply the gateway reads whole before writing (`tools/list` with pinning or list filtering, `tools/call` with `inspection.tool_results`; not for `stdio`). If that is more than 60 seconds, the write deadline for that request moves to that long from now. If not, nothing changes. With the default `request_timeout` only those inspected replies get more (90 seconds). A request for a cached tool that waited for another request making the same call, got nothing from it and then calls the server itself has its time start again from there, also when that time is 60 seconds or less. A client that reads its reply slowly can therefore hold that connection for the wait plus the request's own time: up to 90 seconds with the default `request_timeout` on a `stdio` or `openapi` server, where it was 60. Requests refused with `401`, `403` or `429` or for an unknown server, and `/health`, `/metrics` and `/servers`, keep the 60 seconds. A reply served from the cache and a `503` for an open circuit come after the request was let through, so they have the longer deadline too. See [Timeouts](docs/transports.md#timeouts). (#181)
- A stdio server that leaves a child process holding its stdout open no longer hangs `mcpx scan` or the gateway's shutdown and config reload on Linux and macOS. The client now reaps the server as soon as it exits instead of waiting for the pipe to close, and reads what the server already wrote until the pipe has been idle for 100ms. Before, `Close()` could block until the grandchild exited, which `--timeout` did not bound. If a grandchild keeps writing, `Close` can wait up to 5s (`stdoutExitCap`) before it cuts the reader off. On Windows this is not fixed yet, because its pipes do not support read deadlines; `Close()` can still hang there. On Linux, stdio servers now also run in their own process group, and `Close` kills the group, grandchildren included, while the server is still running or has exited but not yet been reaped. A grandchild of a server that exited on its own is also killed now (see the next entry), and one that calls `setsid` or `setpgid` escapes the group kill (it no longer blocks shutdown). Because servers are in their own group, a terminal Ctrl-C reaches mcpx (which shuts the servers down through `Close`) and not the servers directly, so they can outlive an mcpx that is killed with SIGKILL. On macOS and Windows only the server itself is killed, and lingering grandchildren are left running. (#161)
- On Linux, when a stdio server exits on its own (a crash, or an exit before `Close`), mcpx now kills its process group, grandchildren included, instead of leaving them running; before, they leaked and could pile up across respawns. The kill happens after the exit is observed with `waitid(WNOWAIT)` and before the server is reaped, so the group id cannot have been reused by an unrelated process. A grandchild that calls `setsid` or `setpgid` still escapes. macOS and the BSDs have no process-group kill and are unchanged, and Windows is unchanged and not fixed here (no process groups, and pipes without read deadlines); Windows is tracked in #173. (#174)
- `-watch` no longer applies a config file that is still being written. A changed file is loaded only after its size and modification time have stayed the same for one poll interval, so a save written in two steps (for example, everything before the `auth:` block first) is not applied half done. Reloads now land one to two intervals after a save instead of within one. A reload that turns auth from on to off is now logged at WARN (`config reload turned auth off`) so the change is visible. Writing the file atomically (write a temporary file, then rename it) remains the safe way to update a watched config. (#193)
- `mcpx_info` on `/metrics` now reports the version of the running build. Before, it said `version="0.1.0"` for every build. The `version` label is the version `mcpx version` prints without the leading `v`, the same value `/health` and the startup log show. A new `commit` label carries the commit `mcpx version` prints (`none` when the build has none). A build with no version reports `version="dev"`; `mcpx version` prints only `mcpx dev` for it, so `/metrics` is the one place that build's commit shows. Quotes, backslashes and line feeds in either value are escaped, and the other ASCII control characters (U+0000-U+001F and DEL) become spaces, so a value set with `-ldflags` cannot break the scrape. (#183)
- A build whose `-ldflags` set an empty version, commit or date (`-X main.version=$VERSION` with `VERSION` unset) is now treated like a build with no value set: the version falls back to the module version or `dev`, the commit to the VCS commit or `none`. Before, `mcpx version` printed `mcpx v (commit , built unknown)` and `/health` had an empty version. A version passed as `v1.2.3` now loses that one leading `v`, so `mcpx version` prints `mcpx v1.2.3` (it printed `mcpx vv1.2.3`), and `/health`, the startup log and `/metrics` show `1.2.3`. (#183)
- `tracing.sample_ratio: .nan` (or `.NaN`) is rejected with `tracing.sample_ratio must be a number, not NaN` instead of loading. NaN compares false to both range bounds, so the range check missed it; `math.IsNaN` catches it now. (#167)
- A stdio server that stops reading its stdin no longer blocks the gateway. A request too big for the pipe buffer (about 64 KB on Linux) used to block inside the write forever, with the client's lock held, so `request_timeout` was ignored, every later request to that server hung, and `Close()` could not get the lock: a config reload leaked the server and `SIGTERM` never ended mcpx. A stalled write is now bounded by `request_timeout`: the server must accept at least 16 KiB of input per `request_timeout` while a request is being written, and when it does not, it is killed (part of the request may already be in the pipe, so the stream cannot be reused), the caller gets a 502, the other calls in flight to that server fail too, and a later request starts a fresh server. A server that reads slowly but keeps to that rate is not killed, so a call can take up to the write time plus `request_timeout`. Requests queued behind a stalled write and the `/health` probe are bounded by `request_timeout` as well; they are not answered at once. A client disconnect is still not noticed during a stalled write. `Close()` now closes the server's stdin before it takes the lock, which ends a blocked write at once, so shutdown and reload no longer wait for it. (#179)
- A config reload (`SIGHUP` or `-watch`) no longer restarts every stdio server. Since the reply size limits were added (#56), the gateway asked for each stdio server's client twice per reload with two different settings, so each request replaced the other's client: every reload killed every child, even when the file had not changed, and calls in flight got a `502` (`backend process exited before replying`). Now a server whose entry did not change keeps its process and calls in flight on it complete, and a reload that changes one server's entry restarts that server only. A server is restarted when its `command`, `args`, `env`, `inherit_env`, `env_allow`, `workdir` or `request_timeout` changes; a change to its `policy` applies at once without a restart. A call in flight on a restarted server can still get a `502`. All stdio servers are restarted when the reply size cap changes, because the cap is part of how a child is run. The cap is the larger of `limits.max_response_bytes` and `limits.max_tools_list_bytes`, so changing the smaller of the two without moving the cap restarts nothing. (#180)
- `/health` now reports the real state of a stdio server. It used to ask a client that never started a process, so a server whose `command` did not exist, or that had crashed, was always shown as healthy. It is now unhealthy, with the error, once a request has tried to start it, and healthy again when a later request has restarted it. A stdio server that has not been called yet still counts as healthy, because children are started on the first request. If the gateway itself could not be built (it answers `503` on `/mcp/`), stdio servers are shown as unhealthy with `gateway misconfigured: this server is not being served`. (#180)

### Security

- **Behaviour change:** a request whose `Mcp-Method` or `Mcp-Name` header does not match its body is refused with `400` and JSON-RPC error code `-32020`, and audit-logged. Before, the gateway ignored these headers and passed them on, so something behind it that routes on `Mcp-Name` could be shown a harmless tool while the body called another one. Base64-encoded names are decoded first. Clients that send neither header are not affected, unless they declare `MCP-Protocol-Version: 2026-07-28` or later, which [requires them](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#server-validation). (#91)
- A config file with more than one YAML document is now rejected. Before, mcpx read the first document and skipped the rest without a warning, so an `auth` block (or any other setting) placed after a `---` separator was dropped: the gateway started with auth off and logged `auth=false`, and a `-watch` or `SIGHUP` reload could swap a config that required a token for one that did not. Such a file now fails at startup, on reload and in `mcpx scan`; a rejected reload keeps the previous config running. When the later document parses, the error is `parsing config file: more than one YAML document: mcpx reads a single document, so remove the document separator (--- or ...) and keep every setting in one document (a later document with content starts at line N)`. One that does not parse is rejected with the same message without the line part, or with a plain yaml syntax error. None of these errors repeats the content of the later document. **If your config has settings after a `---`, move them into one document.** A leading `---`, a closing `...`, and a trailing `---` followed by nothing, only comments, or a YAML null (`~` or `null`) still load. (#192)
- `auth.enabled: true` now needs an `auth.type`. Before, a config that turned auth on but left `type` out (or set it to `""`) started, logged `auth=true`, and did not check credentials on any request. Such a config is now rejected at startup and on reload with `auth.type is required when auth.enabled is true ("bearer", "api_key", "oauth" or "none")`; a rejected reload keeps the previous config running. **If your config has `auth.enabled: true` and no `type`, add one** (`bearer`, `api_key` or `oauth`), or set `type: none` if you really want no authentication. Configs with no `auth` block, and configs that already set a `type`, are not affected. As a second safeguard, the auth middleware now answers `401` for any type it does not know, and for `oauth` without an `oauth` section, instead of passing the request on or crashing the request. (#189)
- mcpx now logs a warning at startup and on reload when the `auth` block has settings that are not used because auth is off (`enabled` is not `true`, or `type` is `none`): a `token`, `clients`, `header` or `oauth` section, or a `type` other than `none` on a block that is not enabled. The block is ignored in that case, as before, and the config still loads. The warning names the keys, never their values. A block with only `type: none` gets no warning. (#189)
- `auth.type: none` is now reported as auth off: the `auth=` field in the startup and reload log lines is `false`, and the DNS-rebinding warning (auth off and no Host check) is no longer skipped for it. (#189)

## [0.4.0] - TBD

This release adds response inspection (`inspection.tool_results`), secret and
card-number detection (`inspection.dlp`), `allowed_hosts`, `ops.require_auth`
and global request limits, and makes `mcpx scan` quieter and harder to fool.
It also tightens several defaults. Read "Upgrading from 0.3.x" before you
update a gateway.

### Upgrading from 0.3.x

These are the changes most likely to break a setup that worked on 0.3.x.
The fix is one line each. Other behaviour changes are listed under Changed,
Fixed and Security below; read those too if you parse audit logs, rely on
metric labels, or use the policy engine without inspection.

- **Loopback gateway reached under another name.** With `listen` on a loopback
  address and no `allowed_hosts`, a request whose `Host` is not `localhost`,
  `127.0.0.1`, `[::1]` or the gateway's own listen IP now gets `403` (`host_not_allowed`). This hits a
  reverse proxy that forwards the public `Host`, and names such as
  `host.docker.internal`. Fix: list those names in `allowed_hosts`, or set
  `allowed_hosts: ["*"]` to keep the old behaviour.
- **`cors.enabled: true` with an `allowed_origins` list.** A request with an
  `Origin` that is not on the list (or any `Origin`, when the list is empty)
  now gets `403` (`origin_not_allowed`) on every method, and
  the check also covers `/health`, `/servers` and `/metrics`. Fix: add the
  origin to the list (`null` passes only if listed). Requests with no
  `Origin` and configs that allow `*` are unchanged.
- **Strict config keys.** An unknown or misspelled key anywhere in `mcpx.yaml`
  now fails the load. A top-level key that only holds a YAML anchor (`x-defaults: &d`) counts as
  unknown too. Fix: remove or correct the key named in the error.
- **Audit `client_ip` is a bare IP.** It no longer includes the port
  (`203.0.113.7`, not `203.0.113.7:51234`). Update log parsers; there is no
  setting to get the old form back.
- **4 MiB request body cap.** A larger client request body now gets `413`
  (`request_too_large`). Fix: raise `limits.max_request_bytes`, for example
  `33554432` for 32 MiB.

### Added

- `trusted_proxies` (next to `listen`): CIDR ranges or single IPs of reverse
  proxies. When the direct peer is in the list, the audit `client_ip` comes
  from the right-most `X-Forwarded-For` address that is not itself trusted
  (all lines walked right to left; all trusted: the left-most; a malformed
  entry: the peer). Without it the header is never read. Bad entries fail at
  load. The `Forwarded` header is not supported. Backend `X-Forwarded-*`
  handling is unchanged.
- `mcpx --help` now lists the commands (`scan`, `version`, `help`) before the
  gateway flags, and `mcpx help` and `mcpx version` work as commands.
  An unknown first word such as `mcpx validate` or a typo like `mcpx scna` now
  prints `unknown command`, the usage, and exits with status 2. Before, it
  started the gateway and failed with `failed to load config`.
- `ops.require_auth` (default `false`): puts `/health`, `/servers` and `/metrics`
  behind the same auth as `/mcp/` (bearer, API key or OAuth), so they return
  `401` without credentials. The default keeps them open, which is what a
  Prometheus scraper without credentials needs. The OAuth protected resource
  metadata route stays open. The key is rejected when auth is not enabled.
  See the Prometheus example in `deploy/prometheus/prometheus.yml`.
- `allowed_hosts` (next to `listen`): the `Host` header values the gateway
  answers, matched case-insensitively and port-aware (`gw.example.com`,
  `gw.example.com:8443`, `127.0.0.1`, `[::1]`; no port means any port).
  Anything else gets `403`, reason `host_not_allowed`, on every route. It is
  the guard against DNS rebinding for requests that carry no `Origin`.
  `X-Forwarded-Host` and similar headers are never trusted. See Changed for
  the loopback default.
- `inspection.dlp` finds secrets and card or bank numbers in `tools/call`
  arguments and in tool results, with fixed patterns only (private keys, JWTs,
  AWS access key ids, GitHub and GitLab tokens, and opt-in Luhn-checked cards
  and mod-97-checked IBANs, plus your own RE2 patterns). Arguments can be
  `warn`ed or `block`ed (`403`, reason code `dlp_argument`); results can be
  `warn`ed, `redact`ed (`[REDACTED:<rule>]`) or `block`ed (`dlp_result`), for
  JSON and SSE replies and for stdio servers. A reply that cannot be read is
  refused with `dlp_uninspectable` unless the mode is `warn`. Findings appear
  as a `dlp` field (rule ids and counts, never the matched text) in the audit
  entry and in the new `mcpx_dlp_findings_total` metric. The response cache
  keeps the redacted body. Off by default. See
  [docs/security-model.md](docs/security-model.md#data-loss-prevention-limits)
  for what it does not catch (#118).

- `inspection.tool_results: off|warn|enforce` scans `tools/call` replies for
  hidden Unicode (MCPX001), injection phrases (MCPX002), exfiltration
  instructions (MCPX004), directive language (MCPX007) and long encoded blobs
  (MCPX008), in `content[].text`, `structuredContent`, embedded resource text,
  `resource_link` text, `input_required` messages and JSON-RPC errors. It
  works on HTTP, SSE (event by event, so progress events still stream), stdio
  and OpenAPI backends. `warn` forwards the reply and audit-logs the rule ids
  in a new `findings` field; `enforce` replaces a flagged or unreadable reply
  with a JSON-RPC error. `inspection.max_result_scan_bytes` (default 256 KiB)
  caps what is scanned: a larger reply is blocked in `enforce` and forwarded
  unscanned in `warn`. It is a best-effort filter, not a guarantee; see the
  new "Tool result scan" section in `docs/security-model.md`, which replaces
  the old "out of scope" wording. `examples/poisoned-mcp` has a
  `-poison-results` flag for trying it (#93).

- Stdio servers: `inherit_env: false` starts the child with only `PATH`,
  `HOME` (and the few variables Windows needs), the names in the new
  `env_allow` list, and the server's `env`, instead of the gateway's whole
  environment. The default is unchanged. `mcpx scan --clean-env` does the
  same for scanned stdio servers (#88).

- `limits.max_request_bytes` caps one client request body. A body over the
  limit is refused with `413`, a JSON-RPC error and the new reason code
  `request_too_large`, and is audit-logged; an oversized body is never
  forwarded, even in part. It applies on every transport, with policy and
  inspection on or off. It runs after the global rate limiter (a throttled
  request is refused without reading its body, and an oversized one costs a
  token) and before the per-tool limiter. Exactly
  the limit is allowed. Same rules as the other limits: `0` or unset means
  the default, negative or above 1 GiB is a config error (#78).

### Changed

- `mcpx scan` text output is quieter on first run: the gateway's `INFO stdio
  backend started` lines and the stderr of scanned servers no longer print
  above the report (`-v`/`--verbose` shows the server stderr; a server that
  fails to start still gets its last stderr lines in the error). INFO
  findings are folded into one line per server and rule, a server with only
  INFO findings reads `✓ no warnings` instead of `✓ no issues`, and
  `--verbose` lists each finding. JSON and SARIF carry every finding as before, with the
  new `high-risk-capability` wording.
- `high-risk-capability` now says why it fired: a tool name that suggests
  command execution, deletion or payments, or the server's own
  `destructiveHint` annotation (which Playwright MCP sets on every
  non-read-only tool, such as `browser_hover`). Detection is unchanged.
- **Breaking for loopback gateways reached under another name:** when `listen`
  is a loopback address (`127.0.0.1:...`, `[::1]:...`, `localhost:...`) and
  `allowed_hosts` is not set, a request whose `Host` header is not
  `localhost`, `127.0.0.1` or `[::1]` (any port) now gets `403` with reason
  code `host_not_allowed`, an audit entry and a count in the HTTP metrics.
  This closes the DNS-rebinding gap the `Origin` check leaves, because a
  rebound page can leave `Origin` off a GET but cannot hide the attacker's
  domain in `Host`. Normal local use (`curl localhost:8080`, an MCP client
  pointed at `http://127.0.0.1:8080`) is unaffected. It does break a loopback
  gateway behind a reverse proxy that forwards the public `Host` (nginx
  `proxy_set_header Host $host`), or reached by a container or host alias such
  as `host.docker.internal`. Fix: list those names in `allowed_hosts`, or set
  `allowed_hosts: ["*"]` to keep the old behaviour. A gateway that listens on
  `:8080` or a non-loopback address with no list is unchanged.
- The `Origin` check (explicit `cors.allowed_origins` list) now also covers
  `/health`, `/servers`, `/metrics` and the OAuth metadata route, not only
  `/mcp/`. A monitoring scraper that sends an `Origin` header not on the list
  now gets `403` there; scrapers normally send none.
- Requests refused for their `Origin` or `Host` are now counted in the HTTP
  metrics (`mcpx_requests_total`, status class `4xx`), not only audit-logged.
- The DNS-rebinding startup warning now describes the Host check, also fires
  for `:8080`-style listen addresses (all interfaces), and is logged again on
  every config reload.
- **Breaking for browser setups with an explicit `cors.allowed_origins` list:**
  a request whose `Origin` header is not on the list now gets `403` with the
  usual JSON error (reason code `origin_not_allowed`) for every method,
  preflight included, and an audit entry. Before, such a request was served
  and only the CORS headers were left off. This is the MCP Streamable HTTP
  rule that servers MUST answer `403` to an invalid `Origin`, and it stops a
  DNS-rebinding page from driving the gateway. Requests with no `Origin`
  (curl, native clients) and configs that allow `*` (the default) behave as
  before. Origins are compared case-insensitively, ignoring a trailing slash
  and the default port; `null` passes only if you list it. An empty
  `allowed_origins` with `cors.enabled: true` now refuses every request that
  carries an `Origin`. The gateway also logs a startup warning when it listens
  on loopback with auth off and accepts any origin. See
  [docs/configuration.md](docs/configuration.md#cors) (#89).
- **Behaviour change:** `mcpx.yaml` is decoded strictly. An unknown or
  misspelled key anywhere in the file (for example `deny_toolz`, or `auth`
  placed under a server) now fails the load with an error that names the
  key and its line, instead of being ignored and leaving the setting off.
  A config that starts today but contains such a key will no longer start;
  on `-watch` or `SIGHUP` reload it is rejected and the previous config keeps
  running. `mcpx scan` and the GitHub Action read an `mcpx.yaml` the same
  way. A top-level key that only holds a YAML anchor (`x-defaults: &d`) is
  also unknown now; define the anchor on a real key instead. (#82)
- Docs: the README is now a short front door with a tested quick start. The
  feature reference moved to `docs/` (configuration, policy, transports,
  observability, scanning, architecture, comparison), and the threat model
  moved from `SECURITY.md` to `docs/security-model.md`, which now lists all
  supported JWT algorithms instead of "RS256 only". `examples/production.yaml`
  now uses the valid `${env:NAME}` reference form, and `mcpx.yaml` describes the
  audit `output` values correctly (#81).
- **Behaviour change:** client request bodies are now capped at 4 MiB by
  default (`limits.max_request_bytes`). Before, the gateway buffered a body of
  any size. A client that sends more, such as base64 files in tool arguments,
  now gets `413` until the limit is raised (#78).
- A policy without inspection now reads a request body the way inspection
  does, with the same reason code for the same defect (#71). Newly refused
  with a policy and inspection off: a `null`, boolean, object or array `id`,
  a number `id` longer than 64 characters or with an exponent outside
  -400..400 (reason code `invalid_id`; `1e999` used to be `invalid_message`),
  and a `jsonrpc` that is not a string. A byte order mark is now
  `byte_order_mark` instead of `invalid_json`. With inspection on, a
  duplicate key inside `tools/call` params is now `ambiguous_params` (-32602)
  instead of `ambiguous_keys`, and unusable `tools/call` params are reported
  with the call's method in the audit entry. Client responses with a valid id
  keep working. With inspection on, a client response whose `jsonrpc` is not
  a string is now refused too. A client response with `"id": null` is now
  refused in policy-only mode as well: JSON-RPC 2.0 allows a null id only in
  an error reply to an unparseable request, and server-to-client requests
  always carry an id. When several defects are present, the reason code can
  change: id checks now come before duplicate keys. With inspection on, a body that is not valid JSON and does not start with `{` (such as `foo` or one framed by a vertical tab) is now `invalid_json` (-32700) instead of `invalid_message`. A body with no `method` key still passes through when only a
  policy is on, and duplicate keys outside the top level and `tools/call`
  params are still only refused with inspection on.

### Fixed

- `mcpx scan` and stdio backends: one over-long stderr line no longer hides
  the lines after it. A line over 4 KiB keeps its first 1 KiB and last 3 KiB and reading continues, so the
  `(server said: ...)` text and `-v` output include the server's final error.
  When the text does not fit, the error keeps the end of it, not the start.
  (#150)
- A failed stdio start no longer waits a fixed second when a grandchild process
  (npx, uvx, shell wrappers) keeps stderr open: it now waits at most 100ms
  after the child exits, and the stderr written before exit is kept. A failed
  scan of such a server drops from about 1.03s to about 0.1s. (#153)
- `mcpx scan`: server names, tool names, targets, errors, config paths and
  finding text in the text report, the live `scanned` line, the final
  `mcpx scan: <error>` line and the `--emit-config` comments are cleaned like
  server stderr: escape sequences are removed and bidi or zero-width characters
  show as `\u{XXXX}`. A hostile config can no longer retitle or recolor the terminal.
  JSON and SARIF keep the raw names, and SARIF fingerprints are unchanged. (#156)
- `mcpx scan`: a server that prints a banner or log line on stdout and then
  stays silent failed with only `no reply ... within 3s`, because the scan
  hides the `stdio backend sent invalid JSON` warning. The error now ends with
  `(server wrote non-JSON to stdout: <first line>)`, and `-v` prints every such
  line as `[server] non-JSON on stdout: ...`. Both go through the same
  sanitizer as server stderr. Healthy servers print nothing extra.
- `mcpx scan`: when a server fails to start or answer, the text summary now
  says `1 of 2 servers could not be scanned` (also for skipped servers and
  unreadable configs, or `no tools were inspected`) instead of the green "no
  warnings" / "no issues found". JSON and SARIF are unchanged.
- Metrics: the `server` label of `mcpx_requests_total` and the latency
  histogram, and the `method` label of `mcpx_requests_total`, can no longer be
  chosen by clients. `server` is a configured name or `unknown`; `method` is a
  known MCP method from the client-supplied `X-MCP-Method` header (not
  verified against the body) or the HTTP method, else `OTHER`. Series that used to carry
  made-up names now appear under `server="unknown"` (#139).
- `mcpx scan` now removes whole terminal escape sequences from a server's
  stderr, not just the ESC byte. Color codes (`ESC[31m`), cursor moves, OSC
  window-title strings (ended by BEL or `ESC \`) and C1 controls no longer
  leave text such as `[31m` or `]0;pwned` in the output. A tab or line
  break becomes a space, so words no longer run together. With `-v`, stderr
  lines now escape bidi and zero-width characters (`\u{202E}`) like the
  error tail does, instead of printing them raw. The server name in the
  `[name]` prefix is sanitized the same way. (#152)
- The audit `client_ip` no longer includes the TCP port (`203.0.113.7`, not
  `203.0.113.7:51244`), so entries from one client group together. IPv6 is
  logged without brackets or zone. See `trusted_proxies` under Added for
  logging the client behind a proxy.
- The `tool` label on `mcpx_tool_calls_total` (and, by the cap, `mcpx_cache_lookups_total`) is
  now bounded. A client could call made-up tool names and grow the gateway
  memory and the `/metrics` page without limit. With `inspection.tool_integrity`
  on, only tools in the server's latest `tools/list` get their own series; other
  names, including calls refused as `tool_not_pinned` (which were not counted
  before), are counted as `tool="other"`. In all modes a server has at most 256
  tool labels, the rest fold into `other`. With `enforce`, deny-rate panels can rise because
  `tool_not_pinned` refusals are now counted. Dashboards that list tools will show
  an `other` entry. See
  [docs/observability.md](docs/observability.md#prometheus-metrics) (#84).

- `rate_limit.per_tool` no longer creates a limiter for every tool name a
  client sends. At most 1,024 names get their own bucket; when the table is
  full, buckets that have refilled are dropped (at most once a second), and
  names that still find no room, or are over 128 bytes, share one overflow
  bucket using `tool_rps` and `tool_burst`. Before, a client could grow
  memory without bound and get a fresh burst by sending a new name each
  time. The 429 message no longer echoes a tool name longer than 128 bytes in
  full. (#109)
- Stdio backends: the audit entry for a successful call said `allowed: false`.
  It now says `allowed: true` (found while adding tool result inspection).
- Config validation now rejects `Proxy-Authorization` and
  `Proxy-Authenticate` in `servers[].headers`. These are hop-by-hop
  headers: http and sse backends dropped them silently, and openapi
  backends sent them to the upstream API.

- Policy argument rules no longer round numbers through float64. Integers
  above 2^53 used to alias (`equals: "9007199254740992"` allowed
  `9007199254740993`) and 20-digit values lost digits. Numbers now compare by
  their exact decimal text, with exponents expanded the same way as before
  (`1e2` is `100`). A rule on a non-zero number whose scientific exponent is
  outside -400..400, or whose exponent text has more than 4 digits after
  leading zeros, is denied with the new reason code `arg_number_unsupported`;
  zero is always `0` or `-0`. A tool call with a number that overflows
  float64 (such as `1e999`) in an argument that has no rule used to be refused
  as `invalid_tool_call` (400) and is now forwarded. Cache keys use the exact
  number text, so `1`, `1.0` and `1e0` no longer share a cached reply, and two
  different large integers never do (#69).
- Policy without inspection no longer forwards a body whose `method` is
  `null` or an empty string. Such a body was read as "not an MCP request" and
  skipped policy; it is now refused with 400 `invalid_message`, as it already
  was with inspection on (#70). Bodies with no `method` key at all (`{}`,
  `null`, empty) are still passed through. A client response body that also
  carries `"method": null` or `""` is refused the same way; responses are
  otherwise not judged. A method string with leading or trailing whitespace
  or a control character (U+0000 to U+001F, U+007F), such as `"tools/call "`,
  is refused the same way whenever a policy or inspection is on, since a
  backend that trims it could run a method the gateway never saw.

### Security

- With `inspection.tool_integrity: enforce`, a tool that a server left out of
  its next `tools/list` kept its old pin, so a `tools/call` to it was still
  checked against the old definition and forwarded. Now a tool missing from
  the latest complete list is refused with `tool_not_pinned` until a list
  includes it again. Its pinned hash is kept, so it is still caught if it
  returns changed. With a paginated list (`nextCursor`), nothing is dropped
  until the last page of a list that began at the first page has arrived
  (#124).
- The base images in `Dockerfile` and `Dockerfile.release` are now pinned by
  digest (`image:tag@sha256:...`, the multi-arch index digest), so a moved tag
  cannot change what the same Dockerfile builds, including the image published
  to ghcr.io. Dependabot opens PRs to move the digests (#112).

## [0.3.0] - 2026-12-05

This release adds a GitHub Action that runs `mcpx scan` in CI and shows
findings in code scanning, with line numbers and help links on each result.
Policy now fails closed and has global size limits. Release archives are
signed and ship with SBOMs and build provenance, so you can verify what you
install.

### Added

- GitHub Action for `mcpx scan` (`uses: rohitgollarahalli/mcpx@<tag>`, root
  `action.yml`). It installs a pinned, checksum-verified release (or builds
  from source), scans the given configs, uploads SARIF to code scanning with
  `github/codeql-action/upload-sarif` (pinned to a commit), and fails the job
  at `fail-on`. README has a new "Scan your MCP configs in CI" section.
- `mcpx scan --format sarif`: results point at the line of the server entry
  in JSON/JSONC client configs, use repo-relative URIs, and every rule has a
  `helpUri` and help text. New `docs/scan-rules.md` explains each rule.
  `--format json` findings gain a `line` field when known. In SARIF, a rule's
  `shortDescription` is now its name and the one-line summary moved to
  `fullDescription`. The line is left out when it is ambiguous (a server name
  defined twice in one file).

### Repository

- The README hero is now a short terminal recording of `mcpx scan` against the
  demo poisoned servers ([#64](https://github.com/rohitgollarahalli/mcpx/issues/64)).
  `docs/images/render-demo.py` regenerates it from the real scan output.
- Contributor and security hardening ([#52](https://github.com/rohitgollarahalli/mcpx/issues/52)):
  written coding and security standards in CONTRIBUTING, a supported-versions
  table, response times and verification steps in SECURITY, a security
  section in the PR template, gosec in golangci-lint, OpenSSF
  Scorecard, gitleaks, Dependency Review, fuzz targets for the JSON-RPC
  parsers, and a Makefile that runs the same checks locally. Releases made
  after this also carry an SPDX SBOM per archive, a keyless cosign
  signature on `checksums.txt` and a build provenance attestation.

### Added

- Policy conformance vectors ([#58](https://github.com/rohitgollarahalli/mcpx/issues/58)):
  `testdata/conformance` holds language-neutral YAML test cases (a policy, the
  exact request bytes and the expected decision) that future Rust and Python
  add-ons must pass, and a Go test runs every one in CI. Policy denials now
  carry a stable reason code (`policy.Result.Code`: `tool_denied`,
  `read_only`, `arg_rule_violated`, ...) and the gateway's fail-closed
  refusals have codes too (`batch_unsupported`, `invalid_utf8`, ...). The
  human-readable messages and the gateway's behaviour are unchanged.
- A `limits:` block in `mcpx.yaml` caps what a backend can send:
  `max_tools_list_bytes` (16 MiB), `max_tools_per_server` (10000),
  `max_response_bytes` (64 MiB) and `max_sse_event_bytes` (16 MiB). Applied to
  HTTP and stdio backends and to `mcpx scan`. A breach returns a JSON-RPC
  error naming the limit (or cuts the connection when the reply is already
  streaming) and writes an audit entry, and counts as a failure for the
  circuit breaker. Negative values and values above 1 GiB are config errors.
  `max_tools_per_server` only applies when inspection is on (a warning is
  logged at startup otherwise). `mcpx scan` uses the defaults; they cannot be
  configured for it.

### Changed

- Replies from HTTP backends are now capped at 64 MiB (`limits.max_response_bytes`)
  and tools/list replies at 16 MiB even when inspection is off; before, only
  inspected `tools/list` replies had a cap. Sizes count decoded bytes: the
  client's `Accept-Encoding` is no longer forwarded to HTTP backends (the
  gateway negotiates gzip itself), and a reply with an unrequested
  `Content-Encoding` is refused. The stdio line cap is now
  max(`max_response_bytes`, `max_tools_list_bytes`), 64 MiB by default (it was
  16 MiB).

### Fixed

- A stdio backend that sent a line over the size limit was left running with
  its stream unread, so waiting calls hung until their timeout. The backend
  is now stopped and the calls fail at once.

### Security

- With `inspection.tool_integrity: enforce`, a `tools/call` to a tool that
  pinning had hidden from `tools/list` was still forwarded to the backend, so
  enforce hid a rug-pull but did not stop it. Now a call is refused with `403`,
  JSON-RPC `-32600` and an audit entry, and never reaches the backend, when
  the tool's schema changed since it was pinned (`tool_schema_changed`) or
  the gateway has not seen the tool name in a `tools/list` reply from that
  server (`tool_not_pinned`: never listed, called before any list, renamed,
  or a different case). This is stricter than before: with enforce, clients
  must list tools through the gateway before calling them, and again after a
  gateway restart (pins are kept in memory). `warn` and `off` are unchanged
  (#116).

- With inspection on (`tool_integrity` or `filter_tools_list`), a `tools/list`
  reply the gateway could not read was passed to the client unchecked: a
  backend that answered with SSE, a `Content-Encoding` or a status other than
  200 skipped pinning and filtering. Now:
  - An SSE reply is parsed as it arrives and reading stops at the first
    JSON-RPC response whose id equals the request id (by value, string and
    number kept apart, `1` equals `1.0`); the client gets it as
    `application/json`. A stream that ends or exceeds 16 MiB without a match,
    is malformed, or ends an event without a blank line is blocked. Only
    the first matching response counts (first match wins): later events are
    never read, so a second response in the same stream is ignored. Per the
    SSE spec an empty `event:` name means `message` and a leading byte order
    mark is skipped. A server-to-client request (an event with a method and
    an id) inside a `tools/list` stream cannot be answered while inspecting,
    so it is blocked at once instead of waiting for the timeout. Reading any `tools/list` reply is bounded by the new
    `inspection.tools_list_timeout` (default `30s`; unset or `0` means 30s,
    a negative value is a config error). The timer starts once the response
    headers have arrived, so a server that keeps a stream open cannot hold
    the request.
  - Any `Content-Encoding` other than `identity`, an oversized body, a 2xx
    other than 200, and a body that is not exactly one JSON-RPC response
    object are blocked: batch, trailing data, no result, `tools` missing,
    `null` or not an array, invalid UTF-8, duplicate keys at any depth, or
    case-variant keys such as `result` and `RESULT`. A reply carrying a
    JSON-RPC `error` still passes. A reply must answer the request: its id
    has to equal the request id by value (a backend error with a null id
    passes), and the client always gets its own id back, spelled as sent.
    Stdio `tools/list` replies that fail this check are now blocked with
    `502`. The stdio client decodes and re-encodes each line with Go before
    that check, so case-variant keys are normalised there rather than
    blocked, and a batch line is dropped, so that call times out.
  - A blocked reply gets a JSON-RPC error that echoes the request id exactly.
    2xx replies become `502` (and lose `Set-Cookie`, `Location`, `Refresh`
    and `Link`); non-2xx replies keep the backend's status and headers, and
    if the body is a well-formed JSON-RPC error with no result it passes as
    is, so 401 challenges, 404 session expiry and 429 back-off keep working.
    A notification (no id) answered `202` with an empty body passes. One
    audit entry records a block.
  - What the client receives is always re-encoded from the parsed, filtered
    result, never the backend's original bytes; headers describing the old
    body (`Etag`, `Digest`, `Content-Md5`, `Content-Range`) are dropped.
  - The gateway sends `Accept-Encoding: identity` upstream (Go's transport
    otherwise decompressed gzip with no size limit).
  - Requests, with inspection on, must be exactly one strictly parsed
    JSON-RPC message, or they get `400`: no byte order mark, trailing data,
    invalid UTF-8, duplicate keys at any depth, or case-variant top-level
    `jsonrpc`/`id`/`method`/`params` keys (`Method`); `id` must not be null
    (MCP forbids null request ids, and one can never be matched), and must be
    a string,
    a number that fits a float64 and is at most 64 characters with an
    exponent within 400 (so not `1e999`) or null; a message without
    `method` must carry `result` or `error`; JSON-RPC batch arrays (removed
    from MCP in the 2025-06-18 revision) are rejected. Previously a body Go
    could not parse skipped policy and inspection.
  - `tools/call` params whose `name` or `arguments` key is duplicated or
    differs only in case, or that have duplicate keys at any depth, get
    `400`, with or without inspection. Top-level key ambiguity with
    inspection off is covered by the policy entry below.
  - Rejections echo the request id when it can be read safely, and use
    `null` otherwise.
  - The audit log's `status_code` now records the status the client got
    (previously it was set to 200 for proxied requests and not written by the
    text logger).

  With inspection off and no policy, nothing changes except the always-on
  `tools/call` params check above and the audit `status_code`; with a policy
  set, see the next entry. Fixes #41.

- Policy now fails closed when it cannot read a request, with inspection on
  or off. Before, a `tools/call` that policy could not parse (for example
  `arguments` as an array or string) was allowed, so `deny_tools`,
  `allow_tools` and argument rules never ran, and ambiguous top-level keys
  were only checked with inspection on. Which check applies when:
  - **A policy applies to the server or the calling client** (`read_only`,
    `allow_tools`, `deny_tools` or `tool_rules` set; an empty `policy: {}`
    does not count), inspection on or off. These get `400` with a JSON-RPC
    error before policy runs:
    - a `tools/call` whose params do not parse (missing or non-object
      params, `name` not a string or empty, `arguments` not an object;
      `arguments` `null` or absent still works);
    - a body that is not one JSON-RPC message Go can read: a batch array,
      invalid UTF-8, a byte order mark, trailing data, invalid JSON, `jsonrpc`
      or `method` of the wrong type, an `id` that overflows a float64
      such as `1e999`, or whitespace other than space, tab, CR and LF around
      the message (`\f`, `\v`, NBSP, NEL);
    - top-level `jsonrpc`, `id`, `method` or `params` keys that are duplicated
      or differ only in case (`Params`).
    Compatibility: requests that fail to parse used to be forwarded and now
    get `400` when a policy is set. Duplicate keys elsewhere in the body (a
    client response, `initialize`, notifications) are still allowed with
    inspection off.
  - **Always, with or without a policy:** a `tools/call` whose params have a
    `name` or `arguments` key that is duplicated or differs only in case, or
    any duplicate key at any depth inside params (added in the strict-parsing
    change, #41).
  - **Inspection on:** the strict whole-body checks of #41 apply as before
    (any duplicate key at any depth, null ids, and so on).
  - **Policy engine, for tools that have `tool_rules`:** an argument whose
    name equals a rule's argument name only when case is ignored (`Path` for
    `path`, also the Kelvin sign and long s), and two arguments that collide
    when case is ignored, are denied (`403`), because a backend that matches
    keys case-insensitively would read a different value than the rule
    checked. Tools without rules are unaffected, so `id` and `ID` both work.
  - When a policy applies, the engine also denies a `tools/call` it cannot
    parse or that has an empty tool name. An empty `policy: {}` allows both,
    as before.
  - **No policy and no inspection:** nothing changes beyond the always-on
    params check. The gateway makes no decision about content there, so it
    forwards requests as before.
  Fixes #50.

- JWT validation is stricter (`golang-jwt/jwt` v5.4.0). Tokens that passed
  before are now rejected if a segment contains a line break, if `exp` is
  `0`, or if `aud` has the wrong type. Clients sending such tokens get 401.

- http and sse backends (and the `tools/list` pin for openapi): a client
  could remove headers the gateway sets by naming them in its `Connection`
  header. Go's reverse proxy
  removes the headers listed there after the gateway has added its own, so
  `Connection: Authorization` dropped injected backend credentials, and
  `Connection: Accept` on `tools/list` dropped the `Accept:
  application/json` pin, letting a Streamable HTTP backend answer over SSE
  and skip tool integrity pinning and list filtering. The gateway now
  removes the client-named headers itself before adding its own, and keeps
  only `close` and `keep-alive` in `Connection`. Affects v0.2.0 and
  earlier.
- Protocol upgrades (`Connection: Upgrade`, e.g. WebSocket) are no longer
  passed to backends. After a `101` the connection became a raw tunnel
  that skipped policy checks, tool integrity pinning and `tools/list`
  filtering. mcpx does not proxy WebSocket.

- Releases and the Docker images are now built with a supported Go
  release (1.27), and the minimum Go version for building from source is
  1.26. Builds used Go 1.22, which no longer receives security fixes, and
  `govulncheck` found 56 known vulnerabilities reachable from mcpx code in
  the Go standard library and in dependencies. Updated
  `golang.org/x/net`, `golang.org/x/text`, `google.golang.org/grpc` and the
  OpenTelemetry modules; `govulncheck` now reports none on the current Go
  1.26 and 1.27 patch releases (build with the latest patch release).
  CI runs `govulncheck` on every change.
- JWK EC keys are parsed with `ecdsa.ParseUncompressedPublicKey`, which
  validates the point, instead of building the key from raw coordinates.
- GitHub Actions are pinned to commit SHAs, and Dependabot proposes
  updates for Go modules, Actions and the Docker base image.

- `transport: openapi`: fetching a spec URL no longer follows a redirect
  to another host that is an internal address (loopback, private,
  link-local such as `169.254.169.254`, shared and reserved ranges, and
  their IPv4-mapped, IPv4-compatible, NAT64 and 6to4 IPv6 forms). The
  check runs when the redirect is followed and again on every address
  just before connecting. Through an HTTP proxy, only IP literals and
  `localhost` names are checked, since the proxy resolves the name. Before, a spec host could redirect the
  gateway into its own network (SSRF). Redirects to the configured spec
  host and connections to configured proxies are unaffected.
  **Migration:** if an internal spec host redirects to another internal
  host on purpose, add `allow_internal_redirects: true` under `openapi`.

- `transport: openapi`: a spec URL over plain `http` is refused unless its
  host is `localhost` or a loopback IP. The check runs on the configured
  URL and on every redirect. The spec defines the tool names, descriptions
  and schemas served to MCP clients, so an unencrypted fetch let anyone on
  the network path poison them, even when no credentials were injected.
  **Migration:** if you fetch a spec over plain http from another host on
  purpose, add `allow_http_spec: true` under `openapi`.

### Changed

- `-watch` backs off retries of the same failed config, up to 5 minutes.
  Editing the file retries on the next poll.

- `transport: openapi`: a spec fetched from a URL may use a relative
  `servers[0].url` (`/v1`) or leave out `servers`. The base URL is resolved
  against the configured spec URL, as OpenAPI 3.x specifies, instead of
  being rejected. If `headers` are injected, an explicit `url` is still
  required, so credentials never go to a host the spec only implies (such
  as the docs site or CDN that hosts the spec). The same-host and
  no-downgrade checks still apply, and an explicit default port (`:443`,
  `:80`) no longer counts as another host.

### Fixed

- `mcpx scan` handles SIGTERM like Ctrl-C: it starts no further servers,
  stops the stdio server processes it started directly, and exits 130
  ("interrupted", for SIGTERM too). A second signal exits immediately.
  Before, a cancelled CI job killed the scan at once and left those
  server processes running.
- `mcpx scan --baseline` writes the baseline atomically (temporary file
  and rename), so a scan killed mid-write can no longer leave a truncated
  baseline. Symlinks are followed and the file's mode is kept, as before.
  If the directory or file can't be replaced (a read-only directory, a
  single-file bind mount), it writes in place.
- `transport: openapi`: OpenAPI 3.0 boolean `exclusiveMinimum` /
  `exclusiveMaximum` are rewritten to the numeric JSON Schema 2020-12 form
  in generated tool schemas (`minimum: 5, exclusiveMinimum: true` becomes
  `exclusiveMinimum: 5`). MCP schemas default to 2020-12, where a boolean
  there is invalid and strict validators reject the whole schema.
- `transport: openapi`: `default`, `enum`, `const` and `examples` values are
  copied verbatim instead of being processed as schemas, so example data
  containing `$ref`, `nullable` or `x-` keys is no longer altered.

## [0.2.0] - 2026-11-22

The first tagged release. 0.1.0 below was never published as a tag, so this
release includes everything since the project started.

### Added

- Release builds: prebuilt binaries for Linux, macOS and Windows (amd64 and
  arm64) with SHA-256 checksums, a multi-arch image at
  `ghcr.io/rohitgollarahalli/mcpx` (distroless, non-root), and `install.sh`,
  which verifies the checksum before installing. `mcpx --version` reports the
  release version, commit and build date. Builds made with `go install`
  report the module version and VCS commit instead.
- `openapi.spec` accepts an `http(s)://` URL as well as a file path, so an
  openapi backend can track the API's published spec. The fetch requires a
  `200` response, has a 30s timeout and a 16 MiB size cap, and is repeated
  on every config reload. A failed fetch rejects the reload and keeps the
  running config. Errors redact query strings, and URLs with credentials
  are rejected. https-to-http redirects are refused, and a fetched spec
  may only set the base URL on its own host (never via plain http when
  headers are injected); otherwise `url` must be set.
- `-watch` retries a config that failed to load on later ticks instead of
  waiting for the file to change again.

- `mcpx scan`: a zero-config security scanner for the MCP servers you
  already use. It discovers servers in Claude Desktop, Claude Code, Cursor,
  VS Code, Windsurf, Gemini CLI, Cline, and `mcpx.yaml` configs, runs the
  MCP handshake and `tools/list` against each (it never calls a tool), and
  checks every string in every tool definition and the server instructions
  with 12 rules. The rules cover hidden Unicode (text smuggled in tag
  characters is decoded and shown), prompt injection, sensitive-file
  references, exfiltration, cross-server tool shadowing, name collisions,
  encoded payloads, and rug pulls against a `--baseline` file that uses the
  same canonical hash as tool integrity pinning. Output is text, JSON, or
  SARIF 2.1.0. `--fail-on` sets the CI exit code. `--emit-config` generates
  an `mcpx.yaml` that fronts the scanned servers, denies every
  high/critical tool, and enforces integrity pinning, without copying
  secret values. Includes a deliberately poisoned demo server
  (`examples/poisoned-mcp`, `examples/scan/mcp.json`).
- `transport: openapi` turns any REST API into an MCP server from its
  OpenAPI 3.x spec (JSON or YAML). Every operation becomes a tool, and
  calls go through the full gateway: auth, policy, argument rules, rate
  limiting, caching, circuit breaker, audit, and metrics. Object request
  bodies are flattened so argument rules can constrain body fields. Tools
  carry MCP annotations derived from the HTTP method. Operations can be
  filtered by name, tag, or HTTP method. Credentials come from
  `servers[].headers` and are never exposed to clients or sent across
  redirects to another host. Includes a runnable demo
  (`examples/openapi.yaml`, `examples/mock-rest`).
- Grafana dashboard for the gateway (`deploy/grafana/dashboards/mcpx.json`)
  covering traffic, latency percentiles, policy decisions, denied tools, auth
  failures, rate-limit hits, circuit-breaker state and cache hit ratio, with
  a per-server filter. `docker compose --profile observability up` starts
  Prometheus and Grafana with it pre-loaded. A unit test fails if the
  dashboard references a metric the collector does not expose.
- OAuth mode now verifies ECDSA (`ES256`, `ES384`, `ES512`), Ed25519
  (`EdDSA`), and RSA-PSS (`PS256`/`PS384`/`PS512`) tokens, as well as
  `RS384`/`RS512`, from EC and OKP keys in the JWKS. Before this, only RS256
  worked. Each key is bound to the algorithms its type and curve permit, and
  narrowed further by its JWK `alg` when one is set, so a token header cannot
  pick a different algorithm for a key. `auth.oauth.algorithms` optionally
  limits which algorithms are accepted. HMAC and `none` are never accepted.
  JWKS entries that are malformed or off-curve, encryption keys, and RSA keys
  under 2048 bits are skipped.

- Backend TLS and mutual TLS (`servers[].tls`): a private CA bundle
  (`ca_file`, which replaces the system roots for that backend), a client
  certificate (`cert_file`/`key_file`), `server_name` (SNI and verification
  name), `min_version` ("1.2" or "1.3"), and `insecure_skip_verify` for
  testing. Certificates are loaded and checked at config load and on every
  reload, so a bad file or mismatched key pair is rejected up front. Deep
  health probes use each backend's TLS settings.

- Secret injection for backend credentials. `servers[].headers` sets headers
  on every request forwarded to an HTTP/SSE backend, replacing any
  client-supplied header with the same name, so backend credentials never pass
  through or reach clients. Values (and `servers[].env`, `auth.token`,
  `auth.clients[].token`, `tracing.headers`) can use `${env:NAME}` and
  `${file:PATH}` secret references. These are resolved at load and on every
  reload (rotate with `SIGHUP`) and fail closed when unset, unreadable, or
  empty. Injected header names are validated: reserved and hop-by-hop headers
  are rejected, and values containing CR/LF/NUL are rejected.

### Fixed

- Overlapping reloads (SIGHUP and `-watch`) are serialized, and an older
  load can no longer overwrite a newer config.
- `-watch` no longer reloads a config file caught mid-save. A save that
  truncates before writing could be read as an empty file, which is a valid
  config with no servers, so the gateway briefly dropped every backend. Empty
  files are skipped, and a read is discarded if the file changed during it.

### Security

- The credential a client presents to the gateway (`Authorization` for
  `bearer`/`oauth`, or the API-key header for `api_key`) is now stripped after
  authentication instead of being forwarded to backends. Before this change,
  every backend received the client's gateway token, which is the token
  passthrough the MCP authorization spec forbids. If a backend relied on that
  passthrough, configure its credential under `servers[].headers`. Nothing
  changes when gateway auth is disabled.

- Response caching for idempotent tools (`cache` section). A bounded in-memory
  LRU with per-tool TTLs serves repeat `tools/call` requests without touching
  the backend. Caching is opt-in per tool under `servers[].cache.tools`; entries
  are keyed by server, tool, client identity, and canonical arguments, so
  clients never share one. Errors, `isError` results, streamed responses, and
  bodies over `max_body_bytes` are never stored, and the cache is consulted only
  after policy evaluation. Concurrent identical misses are collapsed into a
  single backend call (single-flight). Responses carry `X-Mcpx-Cache: hit|miss`,
  hits carry `Age`, and `mcpx_cache_lookups_total` / `mcpx_cache_entries` /
  `mcpx_cache_evictions_total` are exported at `/metrics`.

## 0.1.0 - 2026-06-21 (never tagged)

Not tagged or published as a release; its contents ship in 0.2.0. First
public version. mcpx is a lightweight gateway proxy that sits between MCP
clients and MCP servers, adding security and observability without modifying the
backends. Single static binary, single YAML config.

### Added

- Reverse proxy for MCP JSON-RPC over HTTP, with multi-server routing (`/mcp/{server}`).
- Authentication: bearer token, API key, and OAuth 2.1 (JWT/JWKS validation,
  audience binding per RFC 8707, RFC 9728 protected-resource metadata).
- Tool-level access control: per-server allow/deny lists and `read_only` mode.
- Argument-level rules (`equals`, `one_of`, `prefix`, `suffix`, `regex`, `required`).
- Per-client policies with identity from auth, enforced as the intersection of
  server and client policy.
- Tool-integrity pinning: full-schema hashing to detect rug-pull tool mutation
  (CVE-2025-54136), with `off` / `warn` / `enforce` modes.
- `tools/list` filtering so clients never see tools they cannot call.
- Stdio transport: spawn and bridge local MCP servers (`npx`, `uvx`, ...).
- Streamable HTTP (SSE) pass-through.
- Per-backend circuit breaker.
- Global and per-tool rate limiting (token bucket).
- Prometheus metrics at `/metrics`.
- Deep health checks at `/health` with per-backend status.
- Structured JSON audit logging with `X-Request-ID` correlation.
- CORS support and hot config reload (SIGHUP + `-watch`).

[Unreleased]: https://github.com/rohitgollarahalli/mcpx/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/rohitgollarahalli/mcpx/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rohitgollarahalli/mcpx/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rohitgollarahalli/mcpx/releases/tag/v0.2.0

# Configuration

mcpx reads one YAML file, `mcpx.yaml` by default (`-c` picks another). Every section is optional. This page covers the file as a whole and the settings that are not about policy or transports. Keys are checked: an unknown or misspelled key (for example `deny_toolz`) stops the load with an error that names the key and its line, so a typo cannot silently switch off a setting. This includes a top-level key used only to hold a YAML anchor (`x-defaults: &d`): define the anchor on a real key instead, for example on the first server (`- &base`), and reuse it with `<<: *base`. `mcpx scan` reads an `mcpx.yaml` the same way.

The file must be a single YAML document. mcpx reads one document, so settings placed after a `---` separator (an `auth` block, for example) would be dropped. Such a file is rejected at startup, on reload and by `mcpx scan`. When the later document parses, the error is `parsing config file: more than one YAML document: mcpx reads a single document, so remove the document separator (--- or ...) and keep every setting in one document (a later document with content starts at line N)`. A later document that does not parse is rejected too, either with the same message without the line part or with a plain yaml syntax error (`parsing config file: yaml: ...`). None of these errors repeats the content of the later document. On reload the previous config keeps running. These forms are still one document and load as before: a `---` on the first line (also after leading comments), a closing `...`, and a `---` at the end of the file that is followed by nothing, by blank lines and comments only, or by a YAML null (`~` or `null`). Anything else after a `---` or `...` is rejected, including `{}`, a tagged null (`!!null`) and a document that repeats the first one. A file whose first document is empty and whose settings come after a second `---` is rejected too.

Related pages: [policy and tool integrity](policy.md), [transports and size limits](transports.md), [observability](observability.md).

## Full example

```yaml
listen: ":8080"

servers:
  - name: filesystem
    url: http://localhost:3001
    policy:
      allow_tools:
        - read_file
        - list_directory
      deny_tools:
        - write_file
        - delete_file

  - name: database
    url: http://localhost:3002
    policy:
      read_only: true  # blocks tools/call, allows tools/list

  - name: github            # local stdio server, spawned by the gateway
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
    env:
      GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_..."

auth:
  enabled: true
  type: bearer
  token: "your-secret-token"

audit:
  enabled: true
  output: stdout

rate_limit:
  enabled: true
  rps: 100
  burst: 20
  per_tool: true
  tool_rps: 10
  tool_burst: 5

inspection:
  tool_integrity: enforce   # off | warn | enforce - pin tool schemas, block mutation
  filter_tools_list: true   # hide policy-denied tools from tools/list responses
  tools_list_timeout: 30s   # max wait for a tools/list reply once headers arrive (default 30s; 0 or unset = 30s)
  dlp:                      # opt-in, see "Secret and PII detection" below
    arguments: block        # off | warn | block
    results: redact         # off | warn | redact | block
  tool_results: warn        # off | warn | enforce - scan tools/call replies for hidden text and injection phrases
  max_result_scan_bytes: 262144   # largest tools/call reply (or SSE event) that is scanned (default 256 KiB)

limits:                            # size caps; every field optional, values shown are the defaults
  max_tools_list_bytes: 16777216   # one tools/list reply (16 MiB)
  max_tools_per_server: 10000      # tools in one tools/list reply (enforced when inspection is on)
  max_response_bytes: 67108864     # any other non-streaming reply (64 MiB)
  max_sse_event_bytes: 16777216    # one server-sent event (16 MiB); a stream as a whole is not capped
  max_request_bytes: 4194304       # one client request body (4 MiB); larger is refused with 413

tracing:
  enabled: true
  exporter: otlp            # otlp (OTLP/HTTP, default) | stdout (debug)
  endpoint: localhost:4318  # OTLP/HTTP collector (required for exporter: otlp)
  sample_ratio: 1.0         # 0.0-1.0, fraction of requests traced (default 1.0)

cache:
  enabled: true             # per-tool opt-in under servers[].cache.tools
  max_entries: 1000
  default_ttl: 60s
```

The repository's own [`mcpx.yaml`](../mcpx.yaml) is a longer, commented version. More examples are in [`examples/`](../examples/).

## Running and reloading

```bash
mcpx -c mcpx.yaml                # run with a config (default path: mcpx.yaml)
mcpx -c mcpx.yaml -watch         # reload when the file changes (polls every 2s)
mcpx -version                    # print the version (also: mcpx version)
mcpx --help                      # list commands and flags (also: mcpx help)
```

The first word may be a command: `scan`, `version` or `help`. Any other first word (for example a typo such as `mcpx scna`) prints `unknown command`, the usage and exits with status 2 instead of starting the gateway. A stray word after the flags (`mcpx -c x.yaml scna`) is rejected the same way (`unexpected argument`).

| Flag | Default | Meaning |
|---|---|---|
| `-c` | `mcpx.yaml` | Path to the config file |
| `-watch` | off | Reload the config file when it changes |
| `-watch-interval` | `2s` | How often `-watch` checks the file |
| `-version`, `-v` | | Print the version and exit |

Send `SIGHUP` to force a reload at any time: `kill -HUP $(pidof mcpx)`. A reload rebuilds the handler chain atomically. In-flight requests finish against the old config and new ones see the new config. Stdio servers are the one exception: a server keeps its process, and calls in flight on it complete, unless the reload changes how the process is run (`command`, `args`, `env`, `inherit_env`, `env_allow`, `workdir`, `request_timeout`, or the reply size cap from `limits`). Then that server is restarted, and a call in flight on it can fail with a `502`. A change to its `policy` applies at once without a restart (see [Transports](transports.md#stdio-transport-local-mcp-servers)). An invalid config (a file with more than one YAML document included) is rejected, an error is logged, and the previous config keeps running. The same happens when the config is valid but the gateway can't be built from it, for example because a `ca_file` was deleted just after it was checked, or when the [audit log](observability.md#audit-logging) file can't be opened: stdio servers are not touched. If `-watch` started that reload, it tries the file again with a growing pause (up to 5 minutes); after a failed `SIGHUP`, send it again. At startup there is no previous config: if the gateway can't be built, `/mcp/` answers `503` until a reload works, and if only the audit log can't be opened, mcpx logs an error and serves without it. Tracing settings are read once at startup, so changing them needs a restart.

With `-watch`, a changed file is applied only after its size and modification time have stayed the same for one interval, so a reload lands one to two intervals (2 to 4 seconds by default) after the save. This keeps a file that is written in steps from being applied half done. A writer that pauses for longer than a whole interval can still be caught part way, so scripts and config tools should write a temporary file and rename it over the config (an atomic replace). A file that keeps changing more often than once per interval is not applied until it stops; send `SIGHUP` to reload it anyway. A reload that turns auth from on to off is logged at WARN (`config reload turned auth off`), whether it came from `-watch` or `SIGHUP`. With auth off, `/mcp/` and the ops endpoints take requests without credentials.

## Authentication

`auth.type` is `bearer`, `api_key`, `oauth` or `none`. Requests without valid credentials are rejected before they reach any backend.

`auth.type` is required whenever `auth.enabled` is `true`. A config with `enabled: true` and a missing or empty `type` is rejected at startup and on reload with `auth.type is required when auth.enabled is true ("bearer", "api_key", "oauth" or "none")`. To run without authentication on purpose, leave the `auth` block out (the local-development default) or set `type: none`. mcpx treats `type: none` as auth off: the startup log shows `auth=false` and the [DNS-rebinding warning](#host-check-dns-rebinding) still applies.

mcpx logs a warning at startup and on every reload when the `auth` block has settings that are not used because auth is off. Auth is off when `enabled` is not `true`, or when `type` is `none`. The warning appears if, in that state, the block sets `token`, `clients`, `header` or an `oauth` section, or (on a block that is not enabled) a `type` other than `none`. It names the keys that are set and never their values, and the config still loads, so a block that is parked on purpose keeps working. A block with only `type: none` and nothing else gets no warning.

- `bearer`: the client sends `Authorization: Bearer <token>`.
- `api_key`: the client sends the key in a header, `X-API-Key` unless `auth.header` names another.
- `oauth`: the client sends a JWT access token, described below.

A single `auth.token` identifies the caller as client `default`. To give each caller a name for [per-client policies](policy.md#per-client-policies), audit logs and metrics, list them under `auth.clients` (see the example there).

In `oauth` mode mcpx acts as an OAuth 2.1 protected resource server aligned with the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization): it verifies JWT signatures (RSA `RS*`/`PS*`, ECDSA `ES256`/`ES384`/`ES512`, and Ed25519 `EdDSA`) against the authorization server's JWKS and enforces **audience binding** (RFC 8707): a token is rejected unless its `aud` claim names this gateway, which is the spec's defense against token-passthrough and confused-deputy attacks. It also publishes [RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728) Protected Resource Metadata at `/.well-known/oauth-protected-resource` and advertises it via `WWW-Authenticate` on `401` responses.

Browser clients can read `WWW-Authenticate` on `401` responses to discover the protected resource metadata. The metadata endpoint uses the same CORS settings as `/mcp/`, including preflight handling, and remains accessible without credentials so clients can discover the authorization server before logging in.

```yaml
auth:
  enabled: true
  type: oauth
  oauth:
    resource: "https://gateway.example.com/mcp"   # expected token audience
    jwks_uri: "https://auth.example.com/.well-known/jwks.json"
    issuer: "https://auth.example.com"             # optional
    authorization_servers:
      - "https://auth.example.com"
    algorithms: [ES256, RS256]                     # optional allow-list (default: all asymmetric)
```

Each JWKS key is bound to the algorithms its type permits. RSA keys verify `RS*`/`PS*`, each EC curve verifies only its own `ES*` algorithm, and Ed25519 keys verify only `EdDSA`. A key's JWK `alg`, when present, narrows that to exactly one algorithm. A token can therefore never choose to have a key used with a different algorithm, which closes off algorithm-confusion attacks. HMAC (`HS*`) and `none` are never accepted. RSA keys smaller than 2048 bits, encryption keys (`use: enc`), and malformed or off-curve EC keys in the JWKS are skipped.

The credential a client presents to mcpx (the `Authorization` header, or the API-key header) is stripped once it is verified and is **never forwarded to a backend**. Backends that need their own credentials get them through secret injection, described next.

### Protecting `/health`, `/servers` and `/metrics`

By default these three endpoints are open: auth wraps only `/mcp/`. That keeps a Prometheus scraper simple, but anyone who can reach the port can read backend names and URLs (`/servers`), per-backend health and each server's `allow_tools` and `deny_tools` (`/health`), and tool and client names with traffic counts (`/metrics`). Leave them open when the port is only reachable from a trusted network. Turn on `ops.require_auth` when the gateway is reachable by anyone you do not fully trust:

```yaml
auth:
  enabled: true
  type: bearer
  token: "${env:MCPX_TOKEN}"
ops:
  require_auth: true     # default false
```

With it on, the three endpoints use the same check as `/mcp/` and work with `bearer`, `api_key` and `oauth`: no credentials gives `401`, valid credentials give `200`. The config is rejected unless `auth.enabled` is true and `auth.type` is not `none`. The Origin and Host checks still run first. `/.well-known/oauth-protected-resource` stays open, because clients read it before they have a token. Failed attempts count in `mcpx_auth_failures_total`. `/health` needs the credential too, so a container or load balancer probe that cannot send a header will fail: keep it open, or probe a different way. Any named client in `auth.clients` can read the endpoints; there is no separate ops credential. The setting applies on reload. Scrape config for Prometheus is in [`deploy/prometheus/prometheus.yml`](../deploy/prometheus/prometheus.yml).

## Secret Injection

Keep backend credentials in the gateway so clients never see them. `servers[].headers` is set on every request forwarded to that backend and replaces any client header with the same name. Values can reference secrets instead of holding them in plain text:

| Reference | Resolves to |
|---|---|
| `${env:NAME}` | the environment variable `NAME` |
| `${file:PATH}` | the contents of `PATH`, with trailing newlines trimmed (works with Docker and Kubernetes secret mounts) |
| `$${` | a literal `${` |

```yaml
servers:
  - name: github
    url: https://api.githubcopilot.com/mcp/
    headers:
      Authorization: "Bearer ${file:/run/secrets/github_token}"
      X-Tenant: acme
  - name: local
    transport: stdio
    command: npx
    args: ["-y", "some-mcp-server"]
    env:
      API_KEY: ${env:SOME_API_KEY}     # stdio servers get secrets via env
    inherit_env: false                 # child sees only PATH, HOME, env_allow and env above
    env_allow: [LANG]                  # optional: gateway variables to pass through

auth:
  enabled: true
  type: bearer
  token: ${env:MCPX_GATEWAY_TOKEN}     # gateway tokens can be references too
```

References work in `servers[].headers`, `servers[].env`, `auth.token`, `auth.clients[].token`, and `tracing.headers`. Backend URLs are left as written because they show up in logs and on `/servers`. Resolution **fails closed**: an unset variable, an unreadable file, or an empty value stops startup (or rejects the reload). Error messages name the reference and never the value. References are resolved again on every reload. To rotate a credential, update the secret file and send `SIGHUP`; `-watch` only watches the config file itself. Stdio children restart automatically when their resolved env changes.

## Backend TLS and mTLS

`servers[].tls` sets how mcpx connects to an `https` backend. It can trust a private CA, present a client certificate for **mutual TLS**, override the verified server name, and require a minimum TLS version. Health probes use the same settings.

```yaml
servers:
  - name: internal-tools
    url: https://10.0.4.12:8443/mcp
    tls:
      ca_file: /etc/mcpx/internal-ca.pem     # replaces system roots for this backend
      cert_file: /etc/mcpx/gateway.pem       # client certificate (mTLS)
      key_file: /etc/mcpx/gateway.key
      server_name: tools.internal            # SNI and verification name (default: the url host)
      min_version: "1.3"                     # "1.2" (default) or "1.3"
```

Certificates and keys are loaded and checked when the config loads. A missing file, a CA file with no certificates, or a key that doesn't match its certificate stops startup or rejects the reload, instead of failing on the first request. Files are read again on every reload, so to rotate a certificate, replace the files and send `SIGHUP`. `insecure_skip_verify: true` turns verification off and is meant for local testing only.

## Secret and PII detection

`inspection.dlp` looks for secrets in what a model sends to a tool and in what a tool sends back. It is off by default and uses fixed patterns only: no model, no network calls.

```yaml
inspection:
  dlp:
    arguments: block         # off | warn | block   (default off)
    results: redact          # off | warn | redact | block   (default off)
    builtin: [private_key, jwt, cloud_keys, vcs_tokens]   # the default set
    custom:
      - { name: internal-id, regex: "ACME-[0-9]{8}" }
    allow_tools: [vault_read]    # tools exempt from the check, both directions
```

| Field | Meaning |
|---|---|
| `arguments` | Applies to `tools/call`. `warn` forwards the call and records the finding. `block` refuses it with `403`, the reason code `dlp_argument` and no backend call. There is no `redact` for arguments: changing what the model asked for without telling it is worse than refusing. |
| `results` | Applies to the reply to a `tools/call`. `warn` records only. `redact` replaces each match with `[REDACTED:<rule>]`. `block` replaces the whole reply with a JSON-RPC error (reason code `dlp_result`): `502` for a reply that was a success, and the backend's own status when it was already an error. |
| `builtin` | Rule groups. Unset means `private_key`, `jwt`, `cloud_keys`, `vcs_tokens`. `payment_card` and `iban` are opt-in, because a checksum on a long digit string still matches roughly one random number in ten, and more for lists of short numbers. An empty list means no built-in rules. |
| `custom` | Your own [RE2](https://github.com/google/re2/wiki/Syntax) patterns (linear time, at most 64). `name` is 1 to 64 characters of `a-z`, `0-9`, `_`, `-` and is the rule id in audit, metrics and the redaction marker. A pattern that can match the empty string is refused. |
| `allow_tools` | Tool names that skip both checks, for a tool whose job is to handle credentials. Matched on the bare tool name, so a tool of that name on any server is exempt. |

Built-in rules:

| Group | Rule id | Matches |
|---|---|---|
| `private_key` | `private_key` | A PEM or PGP block whose label ends in `PRIVATE KEY` or `PRIVATE KEY BLOCK` ([RFC 7468](https://www.rfc-editor.org/rfc/rfc7468)); the whole block when it has an END line, otherwise everything after the header |
| `jwt` | `jwt` | Three dot-separated base64url parts, the first two starting `eyJ` ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)) |
| `cloud_keys` | `aws_access_key_id` | `AKIA` or `ASIA` followed by 16 upper-case letters or digits ([AWS IAM identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-prefixes)) |
| `vcs_tokens` | `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` or `github_pat_` tokens ([GitHub](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats)) |
| `vcs_tokens` | `gitlab_token` | `glpat-` tokens ([GitLab](https://docs.gitlab.com/ee/security/tokens/)) |
| `payment_card` | `payment_card` | 13 to 19 digits, optionally grouped by spaces or dashes, that pass the Luhn check; a longer digit run is not cut up |
| `iban` | `iban` | An upper-case IBAN of 15 to 34 characters that passes the ISO 13616 mod 97 check |

How it works:

- Strings are checked after JSON decoding, in every string value and object key, so `\u0041`-style escaping does not hide a match. Arguments are checked as a whole (`params`). For results the whole reply is checked, including `content[].text`, `structuredContent` and error messages.
- Both plain JSON replies and `text/event-stream` replies are checked; a stream is checked one event at a time. Non-text content (images, audio, base64 blobs) is not decoded.
- Bare JSON numbers are checked too, as their text, so `{"card":4111111111111111}` is found. A number that matches under `redact` becomes a JSON string (`"[REDACTED:payment_card]"`), because the marker is not a valid number. Only `payment_card` and custom rules can match a number, and the whole number is replaced, including any fraction or exponent. About one in ten random 13 to 19 digit integers passes the Luhn check, so with `payment_card` on, large ids and nanosecond timestamps can match and turn into strings under `redact` (or refuse the reply under `block`).
- With `redact`, two different secret keys in one object would both become `[REDACTED:<rule>]`. The first keeps that name, the next ones get `#2`, `#3` and so on in order of appearance (`[REDACTED:aws_access_key_id]#2`), so no value is lost. A key in the input that equals a marker the gateway already wrote in the same object (it comes after the redacted key) stays a duplicate.
- With `redact` the reply is rewritten with its key order and duplicate keys kept. A plain JSON reply with no findings is forwarded byte for byte. An event stream is always re-emitted event by event, so line endings become LF and `data:` fields are normalised, and a `data:` line that is not JSON (a keepalive such as `data: ping`) ends the stream with `dlp_uninspectable` when `results` is `block` or `redact`.
- A request that is not a tool call but opens or resumes a stream (a `GET`) has its JSON and event-stream replies checked the same way. Batches, duplicate or case-variant keys and a byte order mark are refused with `400` while `inspection.dlp` is on, so a request cannot be read one way by the gateway and another by the backend.
- A reply the gateway cannot read as JSON is refused with the reason code `dlp_uninspectable` when `results` is `block` or `redact`, the same fail-closed rule as the rest of inspection. With `warn` it is forwarded unchecked, which also applies to JSON nested deeper than 10,000 levels. The gateway asks backends for uncompressed replies so it can read them.
- The response cache stores the body the client received: after `redact`, and never a blocked reply. With `warn`, a cached reply is checked again on each hit so the audit entry still carries the finding.
- On an SSE stream `block` cannot change the status that was already sent: the stream ends with a JSON-RPC error event instead.
- Findings are written to the audit entry as `"dlp": {"<rule id>": <count>}` and counted in `mcpx_dlp_findings_total`. The matched text is never logged. See [observability](observability.md).

What it does not catch is listed in the [security model](security-model.md#data-loss-prevention-limits). Cost: reading and rewriting a 1 MiB reply of ordinary text takes about 35 ms with the default groups and about 40 ms with `payment_card` and `iban` on top. A reply made of nothing but digit groups is the worst case for those two rules: about 10 to 100 ms per MiB for repeated card or IBAN numbers, and up to about 0.4 s per MiB for very short groups such as `1 ` or `AB12 `. Scan time grows in a straight line with reply size (one core, Intel Core Ultra 7 155H; `go test ./internal/dlp -bench 'DigitHeavy|1MiB'`).

## Rate Limiting

Two token-bucket limits, both optional:

```yaml
rate_limit:
  enabled: true
  rps: 100          # global requests per second, all clients together (must be above 0)
  burst: 20         # bucket size (must be above 0)
  per_tool: true    # also limit each tool name separately
  tool_rps: 10      # per-tool rate; 0 or unset = use rps (must be finite and not negative)
  tool_burst: 5     # per-tool bucket size; 0 or unset = use burst (must not be negative)
```

A request over a limit gets `429` with a `Retry-After: 1` header. The global limit protects all backends and runs before the request body is read. The per-tool limit has to parse the body to find the tool name, so it runs after the [request size limit](transports.md#size-limits).

`rps` and `tool_rps` must be finite numbers: both fail the load when set to `.nan` or `.inf` (YAML parses both as floats), because NaN compares false against every bound and infinity is no limit at all. A negative `tool_rps` or `tool_burst` also fails the load, with the key named in the error. Setting `tool_rps` or `tool_burst` to `0` (or leaving them unset) means "use the global `rps` and `burst`".

The per-tool limit is keyed by the tool name in the request, across all servers, and the name comes from the client. To keep memory bounded, mcpx keeps at most 1,024 tool names with a bucket of their own. When that table is full, mcpx drops the entries whose bucket has refilled (an idle bucket behaves exactly like a new one, so no decision changes), at most once a second. A name that still finds no room, or a name longer than 128 bytes (the MCP spec says tool names should be 1 to 128 characters from an ASCII set), shares one overflow bucket with the same `tool_rps` and `tool_burst`. So a client that sends many made-up names gets one shared bucket, not a fresh burst per name, and names it sent once and then dropped stop taking up room. A client that keeps 1,024 buckets busy can still push a tool called for the first time into the overflow bucket; the global `rps` limit (required when rate limiting is on) bounds how much it can send. Buckets start full again on every config reload.

## CORS

Browser-based MCP clients need CORS headers. To let one origin in, this is all you need:

```yaml
cors:
  enabled: true
  allowed_origins: ["https://app.example.com"]   # "*" allows any origin
```

Every field, with the defaults written out:

```yaml
cors:
  enabled: true
  allowed_origins: ["https://app.example.com"]
  allowed_methods: [GET, POST, DELETE, OPTIONS]
  allowed_headers: [Content-Type, Authorization, X-API-Key, X-Request-ID, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID]
  max_age: "86400"                               # preflight cache, seconds
```

| Field | Default | Sent as |
|---|---|---|
| `allowed_origins` | none with `enabled: true` (every request that has an `Origin` is refused, see below) | `Access-Control-Allow-Origin` |
| `allowed_methods` | `GET, POST, DELETE, OPTIONS` | `Access-Control-Allow-Methods` |
| `allowed_headers` | `Content-Type, Authorization, X-API-Key, X-Request-ID, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID` | `Access-Control-Allow-Headers` |
| `max_age` | `86400` | `Access-Control-Max-Age` |

`allowed_methods`, `allowed_headers` and `max_age` each fall back to their default when left out or empty. A list you do set replaces the default, it is not added to it: if you set `allowed_headers` to add a header of your own, keep the default entries your client needs. A blank entry in `allowed_methods` or `allowed_headers` (`""`, or only spaces) fails the config load with the field named, for example `cors.allowed_headers[1]: entry is empty`.

The defaults cover what a browser client of the MCP Streamable HTTP transport sends ([spec 2025-06-18, Transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)): it POSTs messages, may GET an SSE stream and should DELETE to end a session; after `initialize` it must send `MCP-Protocol-Version` on every request, and `Mcp-Session-Id` when the server set one; it sends `Last-Event-ID` to resume a stream. The [2026-07-28 revision](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) adds two request headers: `Mcp-Method` on every request, and `Mcp-Name` on `tools/call`, `resources/read` and `prompts/get` only. A client that sends any other header that is not [CORS-safelisted](https://fetch.spec.whatwg.org/#cors-safelisted-request-header) needs it added to `allowed_headers`.

mcpx also sends `Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate` on a CORS reply. This lets page JavaScript read the session id from the `initialize` reply and the OAuth challenge from a `401` response that mcpx itself sends. This header is fixed and has no config field.

The gateway is the only source of `Access-Control-*` headers on `/mcp/` replies: any that a backend sends in its response headers, including on a `103 Early Hints` reply, are dropped. A backend's trailers are not filtered; browsers ignore trailers for CORS. `WWW-Authenticate` is listed in `Access-Control-Expose-Headers` only when the challenge is the gateway's own. A `WWW-Authenticate` header that comes from a backend is still passed to the client, but the reply then exposes only `Mcp-Session-Id`, so page JavaScript cannot read the backend's challenge.

If you leave out `cors` or set `enabled: false`, mcpx still answers CORS with the defaults above and any origin (`*`); the other fields of a disabled block are ignored. CORS applies to `/mcp/` and `/.well-known/oauth-protected-resource` (when OAuth is enabled); `/health`, `/servers` and `/metrics` send no CORS headers. To restrict origins, set `enabled: true` with an explicit list.

### Origin check (DNS rebinding)

The MCP Streamable HTTP transport says servers "MUST validate the `Origin` header on all incoming connections to prevent DNS rebinding attacks" and "If the `Origin` header is present and invalid, servers MUST respond with HTTP 403 Forbidden" ([spec 2026-07-28, Security](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#security-endpoint); the 403 rule was clarified in the [2025-11-25 changelog](https://modelcontextprotocol.io/specification/2025-11-25/changelog)). mcpx follows it when `allowed_origins` is an explicit list:

- A request with an `Origin` that is not on the list gets `403` and `{"error":{"code":"origin_not_allowed","message":"origin not allowed"}}`. This applies to every method on `/mcp/`, including `OPTIONS` preflight and the SSE `GET`. The request never reaches auth, policy or the backend, and it is written to the audit log (`allowed: false`, `status_code: 403`, reason starting `origin_not_allowed`).
- A request with no `Origin` header (curl, native clients, server-to-server) is not affected.
- If the list contains `*`, or CORS is off, no origin is refused. This is the default, so existing setups keep working.
- Matching is exact on scheme, host and port, but ignores case, a trailing `/` and a default port (`https://app.example.com:443` equals `https://app.example.com`). The `Host` header is never used: in a DNS-rebinding attack it names the attacker's domain, which also matches the page's `Origin`.
- `Origin: null` (sandboxed iframes, `file:` pages) is refused unless you list `null`. An empty or repeated `Origin` header is refused.
- A browser also sends `Origin` on same-origin POSTs, so a page served by the gateway itself must have its own origin on the list too.
- An empty list (`enabled: true` with no `allowed_origins`) refuses every request that has an `Origin`.

The check also runs on `/health`, `/servers` and `/metrics`, which send no CORS headers. It sees only requests that carry `Origin`; browsers leave it off same-origin GETs, which is what a page sees after a successful DNS rebind. The [Host check](#host-check-dns-rebinding) below covers those. Refused requests are written to the audit log (when audit is on) and counted in the HTTP metrics (`mcpx_requests_total`, status `4xx`).

The default stays `*`. That is fine for rebinding on loopback because of the Host check below.

### Host check (DNS rebinding)

After a successful DNS rebind a browser treats the attacker's page as same-origin with the gateway and may leave `Origin` off a GET, so the Origin check does not see it. The `Host` header still names the attacker's domain, so mcpx checks it as well. The MCP spec does not require a Host check; its Streamable HTTP security notes ask for Origin validation, say servers should bind to localhost when running locally, and say they should authenticate all connections ([spec 2026-07-28, Security & Endpoint](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#security-endpoint)). The Host check is an extra layer on top of those.

```yaml
listen: "127.0.0.1:8080"
allowed_hosts:                 # optional
  - gw.example.com             # any port
  - "localhost:8080"           # this port only
  - "[::1]"                    # IPv6 literal, brackets optional in this file
```

- A request whose `Host` is not on the list gets `403` and `{"error":{"code":"host_not_allowed","message":"host not allowed"}}` on every route, before anything else runs. It is written to the audit log (`allowed: false`, `status_code: 403`, reason starting `host_not_allowed`) and counted in the HTTP metrics.
- Matching ignores case and a trailing dot. An entry without a port matches that host on any port; an entry with a port matches only that port, and a `Host` with no port counts as 80 or 443. Entries are host names or IPs only: no scheme, path, or wildcard such as `*.example.com` (a config with one fails to load). `"*"` allows every host. IPv6 forms are compared as addresses, so `::1` and `[0:0:0:0:0:0:0:1]` match.
- **Default:** with no `allowed_hosts`, a gateway that listens on a loopback address (`127.0.0.1`, `::1`, another loopback IP, or `localhost`) allows `localhost`, `127.0.0.1` and `[::1]` (and its own listen IP) on any port. A gateway listening on `:8080`, `0.0.0.0` or any other address has no Host check unless you set the list.
- Only the request's own `Host` is used. For an absolute-form request line (`GET http://x/ HTTP/1.1`) that is the host in the request line, as RFC 9112 requires. `X-Forwarded-Host`, `Forwarded` and similar headers are client-controlled and are ignored.
- Behind a reverse proxy, list the name the proxy forwards: nginx with `proxy_set_header Host $host` sends the public name, so add it; with the nginx default the proxy sends `127.0.0.1:8080` (the upstream), which the loopback default already allows. If you cannot list the names, set `allowed_hosts: ["*"]` and rely on auth.
- Reloading (`SIGHUP`, `-watch`) applies a changed list. The listen address does not change on reload, so the loopback default follows the address the process started with.
- mcpx logs a warning at startup and on every reload when auth is off (no `auth` block, `enabled: false` or `type: none`) and no Host check is active (loopback with `allowed_hosts: ["*"]`, or a gateway on all interfaces with no list).

Limits: this stops a browser that was rebound to your gateway. It does not replace auth: any local process, or anyone who can reach the port and set a `Host` header, still passes. Keep auth on for anything beyond a single-user local setup.

## Client IP behind a proxy

The audit log's `client_ip` is the address of the TCP peer, without the port (`203.0.113.7`, not `203.0.113.7:51244`; IPv6 without brackets or zone, IPv4-mapped IPv6 shown as IPv4). Behind a load balancer or ingress that is the proxy's address. To log the real client, list your proxies:

```yaml
trusted_proxies:               # optional; default: none
  - 10.0.0.0/8                 # CIDR range
  - 192.0.2.10                 # single IP, same as /32
  - "2001:db8:ffff::/48"       # IPv6 range; a single IPv6 address counts as /128
```

- Only when the direct peer is inside one of these ranges is `X-Forwarded-For` read. All `X-Forwarded-For` header lines are joined in order and the list is walked from the right: the first address that is not itself trusted is the client. Entries may carry a port (`198.51.100.9:5555`, `[2001:db8::7]:5555`); the port and any IPv6 zone are dropped.
- If every entry is trusted, the left-most one is used. If the header is missing or empty, the peer is used.
- If an entry on the way is not an IP address (including an empty entry such as `a,,b`), the header is not trusted and the peer address is logged.
- Without `trusted_proxies`, or when the peer is not listed, `X-Forwarded-For` is ignored, because any client can send it. List only proxies that you run and that append the address they received the request from (nginx `$proxy_add_x_forwarded_for`, Envoy, HAProxy `option forwardfor` and most cloud load balancers do). A listed proxy that forwards the header without appending lets a client choose its logged address.
- Do not list a range that includes your clients, such as `0.0.0.0/0`: every peer would then be trusted and any client could choose the address that is logged.
- The RFC 7239 `Forwarded` header and `X-Real-IP` are not read.
- The value is used only for the audit `client_ip`, on the audit entries that carry a `client_ip` (the gateway's request entries, including requests refused by the Origin check, the Host check and `limits.max_request_bytes`; the tool-integrity entries have none). It does not affect authentication, rate limiting (which is per gateway or per tool, not per address) or policy, and mcpx does not change the `X-Forwarded-*` headers it sends to backends.
- Each entry is validated when the config loads: a bad CIDR or address fails with `trusted_proxies[N]: ...`. Reloading (`SIGHUP`, `-watch`) applies a changed list.

## Multi-Server Routing

Register several backends under `servers`. Clients address each one by its `name`: `/mcp/filesystem`, `/mcp/database`, `/mcp/github`. Every server has its own policy, headers, TLS settings and cache rules.

## Circuit Breaker

After a configurable number of consecutive backend failures (transport errors or `5xx`), the gateway fails fast with `503` instead of queueing requests against a dead upstream. After a cooldown, limited probe requests test recovery. State survives config hot-reloads.

```yaml
circuit_breaker:
  enabled: true
  failure_threshold: 5
  cooldown: 30s
  half_open_max: 1
```

## Response Caching

Repeat calls to expensive, idempotent tools can be served from memory instead of the backend. Caching is **deny-by-default**: enabling the section caches nothing until you name a tool.

```yaml
cache:
  enabled: true
  max_entries: 1000        # bounded LRU
  default_ttl: 60s         # used by tools with no ttl of their own
  max_body_bytes: 262144   # 256 KiB; larger responses pass through uncached
  purge_on_reload: false   # true empties the cache on every config reload

servers:
  - name: docs
    url: http://localhost:3004
    cache:
      tools:
        search_docs: { ttl: 5m }
        get_page: {}         # inherits default_ttl
```

Every response carries `X-Mcpx-Cache: hit|miss`, and hits also carry an `Age` header. Cached entries survive config hot-reloads, and `mcpx_cache_lookups_total` breaks hits and misses down per server and tool.

With `purge_on_reload: true` a reload empties the cache before the new config serves its first request. A call that was still running under the old config when the reload happened gets its reply, but that reply is not stored, and calls under the new config don't wait for it or share it. So a call under the new config is only ever answered from the cache with a reply produced under the new config. Use it when a reload changes what a reply may contain, for example when it turns on `inspection.dlp.results: redact`.

**What is never cached** - the cache is designed so a wrong answer is impossible rather than unlikely:

- **Anything a client is not allowed to call.** Policy is evaluated *before* the cache, so a newly-denied tool can never be answered from a warm entry.
- **Failures.** JSON-RPC errors, MCP results with `isError: true`, and non-`200` responses are skipped - a transient blip must not be pinned for the whole TTL.
- **Streams.** An SSE or event-stream response passes straight through to the client, unbuffered.
- **Oversized bodies.** Responses past `max_body_bytes` are streamed through, so one huge result cannot evict the whole cache.
- **Replies passed on while they are still arriving.** A reply sent without a `Content-Length`, or one whose body is still arriving about 100ms after its first part, is forwarded to the client as it comes in and is not stored.
- **Tools you didn't name.** No wildcards, no heuristics about which tools "look" read-only.

Entries are keyed by **server + tool + client identity + canonical arguments**, so two clients with different per-client policies never share one, and argument key order doesn't split entries. Cached bodies are re-pointed at the current request's JSON-RPC `id` before being served, so a client always sees a reply to the request it actually sent.

Concurrent identical misses are collapsed by **single-flight**: the first caller fetches, the rest wait and share its result rather than stampeding the backend. They get the result as soon as the gateway has it whole from the backend, before it is written to the first caller, so a first caller that reads its reply slowly does not hold up the others. If the reply turns out to be one that is never cached (any case in the list above, such as a stream, a non-`200` status, a body past `max_body_bytes`, or a reply with no `Content-Length` or one that is slow to arrive), nothing is shared: the waiters stop waiting as soon as that is known and each call the backend themselves. A waiter whose client disconnects stops waiting instead of outliving its request.

Because a hit costs the backend nothing, the cache sits *in front of* the circuit breaker: cached tools keep answering while a backend is down.

### Stdio child environment

By default a stdio server is started with the gateway's whole environment plus
its `env` entries, so it can read every variable the gateway can (the gateway
token, `${env:...}` credentials meant for other servers, cloud keys). To
prevent that, set `inherit_env: false` on the server. The child then gets only:

- `PATH` and `HOME` (plus the variables Windows processes need to start:
  `SYSTEMROOT`, `SYSTEMDRIVE`, `COMSPEC`, `PATHEXT`, `TEMP`, `TMP`,
  `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`), copied from the gateway if set;
- the names listed in `env_allow`, copied from the gateway if set;
- the entries in `env`, which replace an inherited variable of the same name
  (case-insensitively on Windows).

`env_allow` is an error unless `inherit_env` is `false`, and both are only
valid with `transport: stdio`. Changing either restarts the child on reload.
A variable that is unset in the gateway stays unset in the child. The default
(`inherit_env` unset or `true`) is unchanged for now; a later release may make
the restricted mode the default. `mcpx scan --clean-env` applies the same
restriction to the servers a scan starts (a server taken from an mcpx config
also honours its own `inherit_env`).

`env_allow` takes exact names, not patterns (a name with `*` or `?` is a config error). The command itself is looked up on the gateway's `PATH`; a `PATH` you set in `env` is what the child sees. A misspelled `inherit_env` is an unknown key and fails the load. After changing these settings, check the child with a test server that prints its environment.

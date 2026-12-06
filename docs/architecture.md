# Architecture

## Endpoints

| Endpoint | Description |
|---|---|
| `POST /mcp/{server}` | Proxy MCP JSON-RPC requests to the named backend |
| `GET /health` | Deep health check with per-backend status |
| `GET /servers` | List all registered backend servers |
| `GET /metrics` | Prometheus metrics |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 metadata (only when `auth.type: oauth`) |

Only `/mcp/` goes through the auth, rate-limit and policy chain below. `/health`, `/servers` and `/metrics` do not require credentials, and `/servers` lists backend URLs. Keep them off the public network, or restrict them in front of mcpx.

## Request path

Outermost first:

1. CORS and Origin check (an `Origin` not on an explicit `allowed_origins` list gets 403)
2. Metrics
3. Tracing (only when enabled)
4. Auth
5. Global rate limit
6. Request body limit (`limits.max_request_bytes`)
7. Per-tool rate limit
8. Gateway: policy, then cache, then circuit breaker, then proxy to the backend, with an audit entry for the result

Every request is inspected at the MCP protocol level. The gateway parses the JSON-RPC message to get the method and tool name, evaluates policy before forwarding, and inspects `tools/list` replies for schema integrity and list filtering on the way back.

## Code layout

```
cmd/mcpx/                   CLI: gateway entrypoint, middleware chain, `mcpx scan`
internal/
├── config/                 YAML loading, validation, secret references, TLS, file watcher
├── mcp/                    MCP JSON-RPC message types and parsing
├── proxy/                  Core reverse proxy, tools/list inspection, size limits
├── auth/                   Bearer, API key and OAuth 2.1 (JWT/JWKS) middleware
├── ratelimit/              Global and per-tool rate limiting
├── audit/                  Structured audit logging (slog + JSON)
├── policy/                 Tool, argument and per-client policy engine
├── integrity/              Full-schema tool pinning (rug-pull detection)
├── breaker/                Per-backend circuit breaker
├── cache/                  Response cache: bounded LRU, TTL, single-flight
├── stdio/                  Bridges HTTP JSON-RPC onto local stdio MCP servers
├── openapi/                Turns an OpenAPI 3.x spec into MCP tools
├── egress/                 Blocks requests to internal addresses where the operator did not choose the destination
├── scan/                   The `mcpx scan` rules, discovery and reports
├── httperr/                Consistent JSON error envelopes
├── middleware/             X-Request-ID propagation
├── metrics/                Prometheus-compatible metrics (no dependencies)
├── tracing/                OpenTelemetry OTLP tracing and the root-span middleware
├── health/                 Deep health checks with backend probes
└── cors/                   CORS middleware for browser clients
```

Package descriptions come from each package's doc comment. The policy rules are pinned by language-neutral vectors in [`testdata/conformance`](../testdata/conformance/README.md).

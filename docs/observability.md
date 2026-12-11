# Observability

mcpx exposes metrics, traces, health checks and an audit log.

## Prometheus Metrics

`GET /metrics` exposes request counts, latencies, tool usage, policy decisions, auth failures and rate-limit hits in the Prometheus text format. Any Prometheus-compatible system can scrape it. The endpoint does not require credentials by default, so keep it off the public network, or set `ops.require_auth: true` to put it behind the gateway auth and have Prometheus send a bearer token (see [`deploy/prometheus/prometheus.yml`](../deploy/prometheus/prometheus.yml)).

```
mcpx_info{version="0.4.0",commit="abc1234"} 1
mcpx_requests_total{server="filesystem",method="tools/call",status_code="2xx"} 42
mcpx_tool_calls_total{server="filesystem",tool="read_file",decision="allow",client="ci-bot"} 38
mcpx_request_duration_ms_bucket{server="filesystem",le="50"} 35
mcpx_auth_failures_total 3
mcpx_rate_limit_hits_total 1
mcpx_breaker_trips_total 1
mcpx_breaker_state{server="database"} 1
mcpx_cache_lookups_total{server="docs",tool="search_docs",result="hit"} 17
mcpx_cache_entries 24
mcpx_dlp_findings_total{server="docs",direction="result",rule="aws_access_key_id",action="redact"} 2
```

`mcpx_info` is always `1`; its labels carry the build. `version` is the version `mcpx version` prints, without the leading `v`, the same value as `version` in `/health` and in the startup log. `commit` is the commit `mcpx version` prints, or `none` when the build has no commit recorded. A build with no version reports `version="dev"`. For such a build `mcpx version` prints only `mcpx dev`, and `/health` and the startup log carry no commit, so `/metrics` is the one place its commit shows (when the build recorded one). In both values ASCII control characters (U+0000-U+001F and DEL) become spaces, except a line feed, which is escaped. Use it to see which build each gateway runs, for example `count by (version) (mcpx_info)`.

**Label cardinality.** `/metrics` is open to anyone who can reach the gateway, and tool names come from the client, so the `tool` label is bounded. `mcpx_cache_lookups_total` only sees tools with a cache rule, which the operator configures, so it needs just the cap below; the listed-tools rule applies to `mcpx_tool_calls_total`:

- With `inspection.tool_integrity` set to `warn` or `enforce`, a tool gets its own series only while it is in the server's latest `tools/list`. Calls to any other name, including calls refused as `tool_not_pinned` and calls made before the first `tools/list`, are counted under `tool="other"`. A tool that a later `tools/list` leaves out moves to `other` for new calls; its old series stays until restart.
- Whatever the mode, each server has at most 256 distinct tool labels. Further names fold into `tool="other"`. The first 256 names win, so with pinning off a client can use up the budget with made-up names and push real tools it had not yet called into `other`; turn pinning on to prevent that. A server that lists more than 256 tools also has its later-called tools folded into `other`.
- A tool name longer than 128 bytes is counted as `other` too, even if listed. A real tool named `other` shares that series.
- Other labels: `client` is a configured client or OAuth subject, and `rule` in `mcpx_dlp_findings_total` is a built-in or configured rule id. The rate-limit and auth counters carry no labels. The `server` label of `mcpx_requests_total` and `mcpx_request_duration_ms_*` (which has no `method` label) is a configured server name, or `unknown` for any other path. The `method` label is the value of the `X-MCP-Method` request header when it is an MCP method from the specification (revision 2025-11-25); the header is supplied by the client and not checked against the body. Otherwise it is the HTTP method (`GET`, `POST`, ...), else `OTHER`. Do not name a server `unknown`: its series would merge with the fallback.

Dashboards that list or filter by tool will now show `other` as one more entry. Calls refused as `tool_not_pinned` used to be missing from `mcpx_tool_calls_total`; they now appear as `tool="other",decision="deny"`, so deny-rate panels can rise when clients probe unknown names.

**Grafana dashboard.** A ready-made dashboard ships in [`deploy/grafana/dashboards/mcpx.json`](../deploy/grafana/dashboards/mcpx.json): request rate, 5xx ratio, p50/p95/p99 latency, allow-vs-deny policy decisions, top and denied tools (per client), auth failures, rate-limit hits, circuit-breaker state, and cache hit ratio, all filterable by server. To see it running against the demo:

```bash
docker compose --profile observability up --build
open http://localhost:3000        # Grafana, dashboard pre-loaded (admin/admin to edit)
```

Already running Prometheus + Grafana? Point Prometheus at mcpx's `/metrics` (see [`deploy/prometheus/prometheus.yml`](../deploy/prometheus/prometheus.yml)), then import the JSON via **Dashboards → New → Import** and pick your Prometheus datasource. A unit test fails if a panel queries a metric the gateway no longer exposes, so the dashboard can't silently rot.

## Distributed Tracing (OpenTelemetry)

Emit one OpenTelemetry span per request, exported over **OTLP/HTTP** to Jaeger, Tempo, Grafana, or any OTLP collector. Each request produces a root `mcpx.request` span with child spans for policy evaluation (`mcpx.policy`) and the backend call (`mcpx.proxy`), tagged with the server, MCP method, tool, client, and allow/deny decision. Inbound W3C `traceparent` headers are honored and trace context is propagated to instrumented HTTP backends, so a single trace spans the caller, the gateway, and the upstream server.

```yaml
tracing:
  enabled: true
  exporter: otlp            # otlp (OTLP/HTTP, default) | stdout (debug)
  endpoint: localhost:4318  # OTLP/HTTP collector
  service_name: mcpx        # optional (default "mcpx")
  sample_ratio: 1.0         # optional, 0.0-1.0 (default 1.0)
  insecure: true            # optional, plain HTTP; set false for TLS
  headers:                  # optional, e.g. auth for a hosted collector
    authorization: "Bearer ..."
```

Tracing is strictly opt-in: when disabled (the default) it is a no-op with negligible overhead, and no exporter connection is made. It uses the OTLP/HTTP exporter (not gRPC) to keep the binary lean. Settings are read once at startup, so changing them needs a restart.

## Deep Health Checks

`/health` probes each backend server and reports individual status, latency, and policy configuration. Returns `degraded` when some backends are down, `unhealthy` when all are down.

A stdio server has no URL to probe, so `/health` reports the state of its child process: healthy while it runs, and unhealthy, with the error, when it could not be started or has exited. It becomes healthy again once a later request has restarted it. A server that has not been called yet has no process (children are started on the first request) and counts as healthy, so a wrong `command` shows up only after the first call.

```json
{
  "status": "degraded",
  "servers": [
    {"name": "filesystem", "healthy": true, "latency_ms": 2.1},
    {"name": "database", "healthy": false, "error": "unreachable: connection refused"}
  ]
}
```

## Audit Logging

Every request that reaches the gateway is logged as one JSON object with the server name, method, tool name, authenticated client, client IP, policy decision (`allowed`, with a `reason` when denied), cache outcome, status code and latency. With `inspection.dlp` on, an entry that had findings also carries `dlp`, a count per rule id (`"dlp":{"aws_access_key_id":1}`); the matched text is never logged. Requests rejected earlier in the chain are not audited: an authentication failure (`401`) or a rate-limit rejection (`429`) shows up only in the metrics (`mcpx_auth_failures_total`, `mcpx_rate_limit_hits_total`). Every response carries an `X-Request-ID` for correlation. All gateway-generated errors share one JSON envelope, `{"error":{"code":...,"message":...}}`, or a JSON-RPC error when the request carried a parseable message.

```yaml
audit:
  enabled: true
  output: stdout                    # "stdout" (default) or "file"
  # path: /var/log/mcpx/audit.log   # required when output is "file"
```

Entries are always JSON. Any `output` other than `file` writes to stdout. A file is opened in append mode with permissions `0644`.

If the file can't be opened at startup, mcpx logs `failed to initialize audit logger, continuing without audit` and serves requests without an audit log, so check the startup log. On a reload it is an error instead: the reload is rejected, and the running config and its audit log stay in use. This also holds when mcpx started without its audit log: every reload is rejected until the file can be opened or the `audit` settings change.

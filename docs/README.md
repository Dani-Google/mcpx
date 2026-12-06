# mcpx documentation

Start with the [README](../README.md) to install mcpx and run a first gateway.

| Page | Covers |
|---|---|
| [Configuration](configuration.md) | The config file, flags, reloading, auth, secrets, TLS, rate limits, CORS, circuit breaker, cache |
| [Policy and tool integrity](policy.md) | Allow and deny lists, argument rules, per-client policies, tool pinning |
| [Transports and size limits](transports.md) | Streaming, stdio servers, OpenAPI backends, request and reply limits |
| [Observability](observability.md) | Metrics, Grafana, tracing, health checks, audit log |
| [Scanning](scanning.md) | `mcpx scan` and its flags (the GitHub Action is in the README) |
| [Upgrading from 0.3.x](../CHANGELOG.md#upgrading-from-03x) | The changes in 0.4.0 most likely to break an existing setup, and the one-line fix for each |
| [Scan rules](scan-rules.md) | Every scan rule and how to fix a finding |
| [Security model](security-model.md) | What mcpx defends against and what it does not |
| [Architecture](architecture.md) | Endpoints, request path, code layout |
| [Comparison](comparison.md) | mcpx next to other MCP gateways |

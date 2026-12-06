# mcpx

**Secure your MCP servers in 5 minutes. One binary. One config file. No infrastructure to run.**

[![CI](https://github.com/rohitgollarahalli/mcpx/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rohitgollarahalli/mcpx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rohitgollarahalli/mcpx?sort=semver)](https://github.com/rohitgollarahalli/mcpx/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/rohitgollarahalli/mcpx)](go.mod)
[![Go Report Card](https://goreportcard.com/badge/github.com/rohitgollarahalli/mcpx)](https://goreportcard.com/report/github.com/rohitgollarahalli/mcpx)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/rohitgollarahalli/mcpx/badge)](https://scorecard.dev/viewer/?uri=github.com/rohitgollarahalli/mcpx)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Built with Go](https://img.shields.io/badge/built_with-Go-00ADD8.svg)](https://go.dev)

<p align="center">
  <img src="docs/images/scan-demo.gif" alt="Terminal recording of mcpx scan examples/scan/mcp.json: it finds a critical hidden-unicode finding and high-severity exfiltration, prompt-injection and tool-shadowing findings in two poisoned MCP servers" width="820">
</p>

<p align="center"><b>Are the MCP servers you already use safe?</b> Scan the ones configured in Claude Desktop, Claude Code, Cursor, VS Code and other clients, with no gateway to deploy:</p>

```bash
curl -fsSL https://raw.githubusercontent.com/rohitgollarahalli/mcpx/main/install.sh | sh   # Linux/macOS, installs to ~/.local/bin
~/.local/bin/mcpx scan
```

<sub>Above: the real output (long quoted lines cut to fit) from the deliberately malicious demo servers in <a href="examples/poisoned-mcp">examples/poisoned-mcp</a>, via <code>mcpx scan examples/scan/mcp.json</code> (run from a clone of this repo, with Go installed). On Windows, download the zip from <a href="https://github.com/rohitgollarahalli/mcpx/releases">Releases</a>.</sub>

---

## Contents

- [What mcpx does](#what-mcpx-does)
- [Install](#install)
- [Quick start](#quick-start)
- [Scan the servers you already use](#scan-the-servers-you-already-use)
- [Features](#features)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## What mcpx does

[MCP](https://modelcontextprotocol.io/) servers give AI assistants real tools: reading files, querying a database, calling an API. By default, any client that connects can call any tool, with any input, as often as it likes. There is no login, no limit and no record of what happened.

mcpx is a gateway that sits in front of your MCP servers and closes that gap:

- **Auth:** only clients with a valid token, API key or OAuth 2.1 JWT get in.
- **Policy:** you decide which tools each client may call, and with which arguments.
- **Rate limiting:** global and per-tool limits on calls.
- **Audit and metrics:** a JSON log of who called what and whether it was allowed, plus Prometheus metrics and OpenTelemetry traces.
- **Tool integrity:** mcpx notices when a server quietly changes a tool you already approved (a "rug pull").

It is one binary and one YAML file. You point your AI clients at mcpx instead of at your servers, and your servers do not change. It is for developers and small teams who run MCP servers behind Claude, Cursor, VS Code or their own agents and want controls before going to production.

```
MCP client (Claude, Cursor, ...)
      |
      v
  +--------+
  |  mcpx  |   auth, rate limit, policy, audit, metrics, tracing, tool integrity
  +--------+
      |
  +---+--------+
  v            v
Server A    Server B
(filesystem)  (database)
```

## Install

| Method | Command |
|---|---|
| Install script (Linux, macOS) | `curl -fsSL https://raw.githubusercontent.com/rohitgollarahalli/mcpx/main/install.sh \| sh` |
| Prebuilt binaries | [Releases](https://github.com/rohitgollarahalli/mcpx/releases) (Linux, macOS, Windows; amd64 and arm64). Verify with `checksums.txt`. |
| Docker (linux/amd64, linux/arm64) | `docker run -p 8080:8080 -v "$PWD/mcpx.yaml:/etc/mcpx/mcpx.yaml" ghcr.io/rohitgollarahalli/mcpx` |
| Go 1.26+ | `go install github.com/rohitgollarahalli/mcpx/cmd/mcpx@latest` |
| From source | `git clone https://github.com/rohitgollarahalli/mcpx && cd mcpx && go build -o mcpx ./cmd/mcpx` |

- The install script downloads the release binary for your system, checks its SHA-256 checksum and installs it to `~/.local/bin`. Set `MCPX_VERSION=v0.3.0` to pin a release and `INSTALL_DIR=/usr/local/bin` to change the location.
- The released Docker image runs as a non-root user (uid 65532) on a distroless base, so the mounted config must be world-readable (`chmod 644 mcpx.yaml`). Inside the container, `localhost` is the container itself, so point backend URLs at hosts it can reach. (The `Dockerfile` for building from source also runs as non-root, on Alpine.)
- Use Docker for the gateway. `mcpx scan` reads your local client configs, so run it from a binary.
- Release archives are signed. See [SECURITY.md](SECURITY.md#verifying-a-release).

## Quick start

This runs a gateway in front of a mock MCP server from this repository. You need Git and Go 1.26 or newer, and it takes a few minutes.

**1. Build mcpx and start the mock server.**

```bash
git clone https://github.com/rohitgollarahalli/mcpx && cd mcpx
go build -o mcpx ./cmd/mcpx
go run ./examples/mock-mcp &        # mock MCP server on :3001
```

The mock offers three tools: `echo`, `read_file` and `dangerous_delete`.

**2. Start the gateway.**

```bash
./mcpx -c examples/demo.yaml        # gateway on :8080
```

Run `mcpx --help` (or `mcpx help`) to list the commands and gateway flags.

[`examples/demo.yaml`](examples/demo.yaml) forwards `/mcp/demo` to the mock and denies `dangerous_delete`.

**3. Talk to the mock through the gateway.** In a second terminal:

```bash
curl -s localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
# "echo"
# "read_file"                       <- dangerous_delete is hidden by policy

curl -s -w '\nHTTP %{http_code}\n' localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dangerous_delete"}}'
# {"jsonrpc":"2.0","id":2,"error":{"code":-32600,"message":"tool \"dangerous_delete\" is denied on server \"demo\""}}
# HTTP 403
```

The gateway also wrote an audit line for each request to its terminal.

**4. Require a token.** Stop the gateway, save this as `secure.yaml`, and start it again with a token in the environment. Run the `curl` commands in a second terminal where `MCPX_TOKEN` is also set.

```yaml
listen: ":8080"

servers:
  - name: demo
    url: http://localhost:3001
    policy:
      deny_tools: [dangerous_delete]

auth:
  enabled: true
  type: bearer
  token: ${env:MCPX_TOKEN}

audit:
  enabled: true
  output: stdout

inspection:
  tool_integrity: enforce    # drop a tool if its definition changes
  filter_tools_list: true    # hide denied tools from clients
```

```bash
export MCPX_TOKEN=change-me
./mcpx -c secure.yaml
```

```bash
export MCPX_TOKEN=change-me           # in the second terminal
curl -s localhost:8080/mcp/demo -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
# {"error":{"code":"unauthorized","message":"missing Authorization header"}}

curl -s -H "Authorization: Bearer $MCPX_TOKEN" localhost:8080/mcp/demo \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools[].name'
```

**5. Use your own servers.** Replace the `servers` entry with your backends, and point each client at `http://localhost:8080/mcp/<server name>` instead of at the server. Local stdio servers (`npx ...`, `uvx ...`) work too. See [Configuration](docs/configuration.md) and [Transports](docs/transports.md).

No Go? `docker compose up --build` starts the same demo, with the mock and gateway in containers. To see metrics in Grafana as well, add `--profile observability` (see [Observability](docs/observability.md)).

## Scan the servers you already use

`mcpx scan` checks the MCP servers in your Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI and Cline configs. It connects to each one the way your client does and checks every tool definition (descriptions, parameter schemas, enums, defaults and server instructions) for known attacks on AI agents: hidden Unicode, prompt injection, exfiltration, tool shadowing and rug pulls. It needs no gateway.

```bash
mcpx scan                                    # every client config it can find
mcpx scan ~/.cursor/mcp.json                 # one config (JSON, JSONC, or an mcpx.yaml)
mcpx scan --baseline .mcpx-baseline.json     # pin tool hashes; later scans flag rug pulls
mcpx scan --format sarif > mcpx.sarif        # GitHub code scanning
mcpx scan --fail-on medium                   # CI gate: exit 1 at or above this severity
mcpx scan --emit-config > mcpx.yaml          # a gateway config that blocks every tool with a high or critical finding
```

The scanner only runs the MCP handshake and `tools/list`, and never calls a tool. stdio servers are started the way your client starts them, so scan only configs you would run anyway. Try it on the bundled malicious demo servers from a clone of this repo: `go run ./cmd/mcpx scan examples/scan/mcp.json`.

The full flag list and every rule are in [Scanning](docs/scanning.md) and [scan rules](docs/scan-rules.md).

### Scan your MCP configs in CI

Add `.github/workflows/mcpx-scan.yml` to your repository (also kept, and
linted, as [examples/ci/mcpx-scan.yml](examples/ci/mcpx-scan.yml)). Findings show
up in the Security tab (code scanning), and the job fails when a finding is at
or above `fail-on`.

```yaml
name: mcpx scan
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "17 5 * * 1"   # weekly: catches servers that changed since you last looked

permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning
  actions: read            # only needed in private repositories

jobs:
  scan:
    runs-on: ubuntu-latest   # Linux and macOS runners only; Windows is not supported
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: rohitgollarahalli/mcpx@v0.3.0   # or pin to a commit SHA
        with:
          paths: .mcp.json .vscode/mcp.json
          fail-on: high
          # Fork and Dependabot pull requests get a read-only token and cannot
          # upload to code scanning. The job still scans and gates; it just
          # skips the upload there.
          upload-sarif: ${{ github.event_name != 'pull_request' || (github.event.pull_request.head.repo.full_name == github.repository && github.actor != 'dependabot[bot]') }}
```

| Input | Default | What it does |
|---|---|---|
| `paths` | `.mcp.json` | Config files to scan, separated by spaces or newlines. Paths that contain spaces are not supported. |
| `fail-on` | `high` | Fail at or above this severity: `info`, `low`, `medium`, `high`, `critical`, or `none`. |
| `version` | pinned release | mcpx release to install (checksum verified), such as `v0.3.0`, or `source` to build the action's own commit (needs Go on the runner). |
| `baseline` | none | Baseline file of tool hashes, to flag changed tools (rug pulls). **Commit the file**: if it is not in the checkout, every run creates a new one, records the tools as they are now, and detects nothing. |
| `upload-sarif` | `true` | Upload to code scanning. Private repositories need GitHub Code Security; set `false` otherwise. |

Notes:

- Linux and macOS runners only. Windows runners are not supported.
- A run that checked nothing (no config found, a server that could not be
  scanned) fails instead of passing as clean.
- Scanning starts the servers in your config the way your client does, so only
  scan configs you would run anyway.
- Rule ids and fixes are in [docs/scan-rules.md](docs/scan-rules.md).

Without the action, use the CLI directly: `mcpx scan --format sarif --fail-on high .mcp.json > mcpx.sarif`.

## Features

| Feature | What it does | Docs |
|---|---|---|
| Authentication | Bearer token, API key, or OAuth 2.1 (JWT with audience binding, RFC 8707, and RFC 9728 metadata) | [Configuration](docs/configuration.md#authentication) |
| Secret injection | Backend credentials stay in the gateway; `${env:NAME}` and `${file:PATH}` references | [Configuration](docs/configuration.md#secret-injection) |
| Backend TLS and mTLS | Private CAs, client certificates, minimum TLS version | [Configuration](docs/configuration.md#backend-tls-and-mtls) |
| Tool policy | Allow, deny and read-only per server; hides denied tools from `tools/list` | [Policy](docs/policy.md#tool-level-access-control) |
| Argument rules | Constrain what a tool may be called with (`equals`, `one_of`, `prefix`, `suffix`, `regex`, `required`) | [Policy](docs/policy.md#argument-level-rules) |
| Per-client policies | Each caller gets an identity and a narrower policy | [Policy](docs/policy.md#per-client-policies) |
| Tool integrity pinning | Hashes each tool's full schema and flags or drops changes | [Policy](docs/policy.md#tool-integrity-pinning) |
| Secret and PII detection | Opt-in: finds known token formats, private keys and checksummed numbers in tool arguments and results; block, redact or warn | [Configuration](docs/configuration.md#secret-and-pii-detection) |
| Rate limiting | Global and per-tool token buckets | [Configuration](docs/configuration.md#rate-limiting) |
| Circuit breaker | Fails fast with `503` when a backend keeps failing | [Configuration](docs/configuration.md#circuit-breaker) |
| Response caching | Opt-in per tool, never caches errors or anything a client may not call | [Configuration](docs/configuration.md#response-caching) |
| Streaming | Streamable HTTP (SSE) passes through unbuffered | [Transports](docs/transports.md#streaming-sse) |
| Stdio servers | Spawns and bridges local MCP servers (`npx`, `uvx`) | [Transports](docs/transports.md#stdio-transport-local-mcp-servers) |
| OpenAPI to MCP | Turns any OpenAPI 3.x REST API into MCP tools | [Transports](docs/transports.md#openapi--mcp-any-rest-api-no-mcp-server-needed) |
| Size limits | Caps on request bodies, replies and events | [Transports](docs/transports.md#size-limits) |
| Observability | Prometheus metrics, a Grafana dashboard, OpenTelemetry traces, deep `/health`, JSON audit log | [Observability](docs/observability.md) |
| Hot reload | `SIGHUP` or `-watch` reloads the config with no downtime | [Configuration](docs/configuration.md#running-and-reloading) |
| Scanner | `mcpx scan` finds poisoned tools in your existing setup | [Scanning](docs/scanning.md) |

How mcpx compares with other MCP gateways: [Comparison](docs/comparison.md).

## Configuration

Everything lives in one YAML file. Every section is optional. A small example:

```yaml
listen: ":8080"

servers:
  - name: filesystem                 # served at /mcp/filesystem
    url: http://localhost:3001
    policy:
      allow_tools: [read_file, list_directory]
      deny_tools: [write_file, delete_file]

  - name: github                     # a local stdio server, started by the gateway
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-github"]
    env:
      GITHUB_PERSONAL_ACCESS_TOKEN: ${env:GITHUB_TOKEN}

auth:
  enabled: true
  type: bearer
  token: ${env:MCPX_TOKEN}

rate_limit:
  enabled: true
  rps: 100
  burst: 20

audit:
  enabled: true
  output: stdout

inspection:
  tool_integrity: enforce            # off | warn | enforce
  filter_tools_list: true
  tool_results: warn                 # off | warn | enforce: scan tools/call replies for hidden text and injection phrases
```

`${env:NAME}` reads an environment variable, and mcpx refuses to start if it is unset, so export `MCPX_TOKEN` and `GITHUB_TOKEN` first. The full example, every setting and the `-c`, `-watch` and `SIGHUP` options are in [Configuration](docs/configuration.md). The repository's [`mcpx.yaml`](mcpx.yaml) is a commented reference, and [`examples/`](examples/) has more configs.

The gateway serves these endpoints:

| Endpoint | Description |
|---|---|
| `POST /mcp/{server}` | Proxy MCP JSON-RPC requests to the named backend |
| `GET /health` | Per-backend health check |
| `GET /servers` | List the registered backends |
| `GET /metrics` | Prometheus metrics |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 metadata (only when `auth.type: oauth`) |

By default only `/mcp/` requires credentials: `/health`, `/servers` and `/metrics` are open, so keep them off the public network or set `ops.require_auth: true` to put them behind the same auth (see [Configuration](docs/configuration.md#protecting-health-servers-and-metrics)). The audit `client_ip` is the peer address without the port. Behind a load balancer, set `trusted_proxies` so it is read from `X-Forwarded-For` instead (see [Configuration](docs/configuration.md#client-ip-behind-a-proxy)); the `Forwarded` header is not supported. To scrape `/metrics` with credentials, see [`deploy/prometheus/prometheus.yml`](deploy/prometheus/prometheus.yml).

## Documentation

| Page | Covers |
|---|---|
| [Configuration](docs/configuration.md) | The full config file, auth, secrets, TLS, rate limits, CORS, circuit breaker, cache |
| [Policy and tool integrity](docs/policy.md) | Allow and deny lists, argument rules, per-client policies, pinning |
| [Transports and size limits](docs/transports.md) | Streaming, stdio, OpenAPI, request and reply limits |
| [Observability](docs/observability.md) | Metrics, Grafana, tracing, health checks, audit log |
| [Scanning](docs/scanning.md) and [scan rules](docs/scan-rules.md) | `mcpx scan` and every rule and how to fix it |
| [Security model](docs/security-model.md) | What mcpx defends against and what it does not |
| [Architecture](docs/architecture.md) | Request path and code layout |
| [Comparison](docs/comparison.md) | mcpx next to other MCP gateways |
| [Roadmap](ROADMAP.md) | What is done and what is planned |
| [Changelog](CHANGELOG.md) | Release notes |

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers setup, the checks to run, commit style and how pull requests are reviewed. Look for issues labeled [good first issue](https://github.com/rohitgollarahalli/mcpx/labels/good%20first%20issue). Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

```bash
make check    # build, vet, test, lint, govulncheck
```

## Security

To report a vulnerability, use [GitHub Security Advisories](https://github.com/rohitgollarahalli/mcpx/security/advisories/new), not a public issue. [SECURITY.md](SECURITY.md) has the supported versions and what to expect. What mcpx does and does not defend against is in the [security model](docs/security-model.md).

## License

MIT. See [LICENSE](LICENSE).

If mcpx is useful to you, a star helps other people find it.

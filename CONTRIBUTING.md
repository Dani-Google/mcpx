# Contributing to mcpx

Thanks for your interest in mcpx. This document covers how to set up, develop, test, and submit contributions.

## Getting Started

### Prerequisites

- Go 1.26 or later (a supported Go release)
- Git

### Setup

```bash
git clone https://github.com/rohitgollarahalli/mcpx
cd mcpx
go build -o mcpx ./cmd/mcpx
```

### Running Tests

```bash
go test -race ./...
```

### Linting

```bash
go vet ./...
# If you have golangci-lint installed:
golangci-lint run
```

## Project Structure

```
cmd/mcpx/main.go           CLI entrypoint and middleware chain
internal/
├── config/config.go        YAML config loading and validation
├── mcp/message.go          MCP JSON-RPC message types and parsing
├── proxy/proxy.go          Core reverse proxy with request inspection
├── auth/auth.go            Bearer token and API key middleware
├── ratelimit/ratelimit.go  Global and per-tool rate limiting
├── audit/audit.go          Structured audit logging
├── policy/policy.go        Tool-level allow/deny policy engine
├── metrics/metrics.go      Prometheus-compatible metrics
├── health/health.go        Deep health checking with backend probes
└── cors/cors.go            CORS middleware for browser clients
```

## How to Contribute

### Picking an issue

1. Look at issues labeled [`good first issue`](https://github.com/rohitgollarahalli/mcpx/labels/good%20first%20issue) (small, well scoped) or [`help wanted`](https://github.com/rohitgollarahalli/mcpx/labels/help%20wanted) (bigger). Each one has a **Done when** list: that is what the PR needs to do.
2. Skip issues that already have an assignee.
3. Comment that you would like to take it. The maintainer assigns you, usually within a day or two. Please wait for that before starting, so two people don't work on the same thing.
4. If the issue says to agree on a design first, write your plan in the issue before coding.
5. Open a draft PR early if you want feedback.

If an assigned issue has no activity (no comment, commit or PR) for 14 days, it may be unassigned so someone else can pick it up. Just comment if you need more time.

### Reporting Bugs

Use the [bug report form](https://github.com/rohitgollarahalli/mcpx/issues/new/choose). Security problems go to [private reporting](https://github.com/rohitgollarahalli/mcpx/security/advisories/new) instead.

### Suggesting Features

Use the [feature request form](https://github.com/rohitgollarahalli/mcpx/issues/new/choose). Describe the problem first, then the solution. For questions, use [Discussions](https://github.com/rohitgollarahalli/mcpx/discussions).

### Submitting Code

1. Fork the repo
2. Create a branch: `git checkout -b fix/short-name` or `feat/short-name`
3. Write your code and tests (a bug fix starts with a test that fails without it)
4. Run `go test -race ./...`, `go vet ./...` and `golangci-lint run`
5. Add a line to `CHANGELOG.md` under `## [Unreleased]`
6. Commit with a clear message: `feat: add websocket transport support`
7. Push and open a PR against `main` that says `Fixes #<issue number>`

### What happens after you open a PR

- **CI waits for approval.** For pull requests from forks, the maintainer has to approve each CI run before it starts, as a safety measure. A check that says "waiting for approval" is normal.
- CI runs the build, race tests, vet and golangci-lint (`build`), the tests on the oldest supported Go (`test-min-go`), and `govulncheck`. `build` and `test-min-go` must pass to merge. If `govulncheck` fails because of a new advisory that your change did not cause, say so in the PR.
- The maintainer reviews the PR. Reply to comments and push fixes to the same branch. Review threads need to be resolved before merging.
- PRs are squash-merged, so your PR title becomes the commit message on `main`. Use the [Conventional Commits](https://www.conventionalcommits.org/) style in the title.

### Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` new feature
- `fix:` bug fix
- `docs:` documentation only
- `test:` adding tests
- `refactor:` code change that neither fixes a bug nor adds a feature
- `chore:` build process or tooling changes

### Code Style

- Follow standard Go conventions (`gofmt`, `go vet`)
- Every exported function needs a doc comment
- Every new package needs a package-level doc comment
- Tests go in `_test.go` files in the same package
- No external dependencies without discussion — mcpx stays lightweight

### What We're Looking For

Check the [ROADMAP.md](ROADMAP.md) for planned work. High-impact areas:

- **Transport support**: SSE, WebSocket, stdio proxying
- **Security**: OAuth 2.1, JWT validation, mTLS
- **Observability**: OpenTelemetry integration
- **Tests**: Integration tests, edge cases, error paths
- **Documentation**: Architecture docs, usage examples, tutorials

## Code of Conduct

Be respectful, be constructive, be kind. We're all here to build something useful. This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

Security issues: please use [private reporting](https://github.com/rohitgollarahalli/mcpx/security/advisories/new), not a public issue (see [SECURITY.md](SECURITY.md)).

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

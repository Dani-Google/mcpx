# Contributing to mcpx

Thanks for your interest in mcpx. This page covers how to build, test, lint and submit a change.

## Getting Started

### Prerequisites

- Go 1.26 or later (a supported Go release)
- Git
- [golangci-lint](https://golangci-lint.run/welcome/install/) v2.15, for the lint step

### Setup

```bash
git clone https://github.com/rohitgollarahalli/mcpx
cd mcpx
go build -o mcpx ./cmd/mcpx
```

To see your build work, follow the [Quick start](README.md#quick-start).

### Running the checks locally

CI runs these, so run them before you push. `make check` runs the first five.

```bash
go build ./...
go vet ./...
go test -race ./...          # the race detector is required, not optional
golangci-lint run            # v2.15; includes gosec, see .golangci.yml
make vuln                    # govulncheck
make secrets                 # gitleaks over the git history
make fuzz                    # short fuzz run of the JSON-RPC and config parsers
```

## Project Structure

`cmd/mcpx` holds the CLI and the middleware chain. Everything else is a package under `internal/`. [docs/architecture.md](docs/architecture.md) lists every package and the order a request passes through them. Documentation lives in `README.md` and `docs/`.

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
4. Run the checks (`make check`, see "Running the checks locally")
5. Add a line to `CHANGELOG.md` under `## [Unreleased]`
6. Commit with a clear message: `feat: add websocket transport support`
7. Push and open a PR against `main` that says `Fixes #<issue number>`

### What happens after you open a PR

- **CI waits for approval.** For pull requests from forks, the maintainer has to approve each CI run before it starts, as a safety measure. A check that says "waiting for approval" is normal.
- CI runs the build, race tests, vet and golangci-lint with gosec (`build`), the tests on the oldest supported Go (`test-min-go`), `govulncheck`, a short fuzz run, gitleaks, and Dependency Review. GitHub runs CodeQL separately. CI must be green before merge: `build` and `test-min-go` at minimum, and the rest are expected to pass too. If `govulncheck` fails because of a new advisory that your change did not cause, say so in the PR.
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

### Coding standards

mcpx sits between AI clients and tool servers and enforces security policy, so a bug here can be a security bug. These rules are what review checks.

**General**

- Follow standard Go conventions (`gofmt`, `go vet`). Every new exported identifier gets a doc comment, and every new package has a package comment.
- Handle every error. Wrap with `fmt.Errorf("doing x: %w", err)` so the cause survives. Never discard an error from something that decides access (parsing a token, evaluating policy, reading a pinned hash). Ignoring a `Write` to an HTTP response is the accepted exception, see `.golangci.yml`.
- No `panic` in request paths. Input from clients and backends is untrusted and must not crash the gateway.
- Keep goroutines owned: something starts them, something stops them, and tests run clean under `-race`.
- Comments explain why, not what.

**Anything security-relevant must fail closed**

This covers auth, policy, tool integrity pinning, `tools/list` filtering, rate limits, TLS, header handling, and anything else that decides whether a request or response is allowed through.

- If the code cannot tell whether something is allowed (a parse error, an unexpected type, a missing field, a timeout, an oversized body), the answer is "no" and the request is rejected or the tool is dropped. Never skip the check and pass the message through.
- Parse strictly. Reject unknown shapes, duplicate keys and wrong types rather than guessing, and do not rely on a lenient decoder agreeing with the backend's decoder.
- Compare secrets with `crypto/subtle`, and never log tokens, API keys or request bodies that may contain them.
- Do not add a config option that turns a protection off without it being named clearly (for example `insecure_skip_verify`), documented as unsafe, and rejected in combinations that make no sense.
- Operator-supplied values (config paths, the stdio command) are trusted. Values from a client request or a backend response never are: do not use them to build file paths, commands, URLs or headers without validating them.
- Files and directories that hold sensitive data (audit logs, secrets, caches) are created `0600` / `0700` unless there is a stated reason. The audit log does not do this yet, see #53.
- If gosec or another linter flags a line, fix it. A `//nolint` is the exception and always carries a reason, as the existing ones do (`staticcheck`, with the tracking issue; `gosec`, for operator-supplied paths and commands).

**Tests**

- Every behavior change has a test. A bug fix starts with a test that fails without the fix.
- Security-relevant code needs tests for the bad cases (malformed input, bypass attempts, the fail-closed path), not only the happy path.
- New code that parses untrusted input should come with a fuzz target. Today the JSON-RPC message parsers (`internal/mcp/fuzz_test.go`) and config loading (`internal/config/fuzz_test.go`) are fuzzed; more targets are welcome.
- Tests do not touch the network or depend on timing that varies by machine.

**Dependencies**

- mcpx stays small. Do not add a module without saying in the PR why the standard library or existing code is not enough, and who maintains it. Dependency Review in CI blocks known-vulnerable additions.
- Keep `go.mod` and `go.sum` tidy (`go mod tidy`).
- GitHub Actions in workflows are pinned to a full commit SHA with the version in a comment. Dependabot keeps them current.
- Base images in the root `Dockerfile*` files are pinned as `image:tag@sha256:<digest>` (the multi-arch index digest, from `docker buildx imagetools inspect <image:tag>`). Dependabot updates them; a test fails if one loses its digest.

**Docs**

- A user-visible change updates the matching page in `docs/` (and `README.md` if it changes the quick start or the feature list), `mcpx.yaml`, and `CHANGELOG.md` (`## [Unreleased]`). Security fixes go under `### Security` and say which versions are affected.
- Every command, flag, config key and default you write down must match the code. Run the command before you document it.
- Keep the voice plain: short sentences, active voice, no marketing words.

### What we're looking for

See [ROADMAP.md](ROADMAP.md) for planned work. Tests (integration tests, edge cases, error paths) and documentation (tutorials, usage examples) are always welcome.

## Code of Conduct

Be respectful, be constructive, be kind. We're all here to build something useful. This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

Security issues: please use [private reporting](https://github.com/rohitgollarahalli/mcpx/security/advisories/new), not a public issue (see [SECURITY.md](SECURITY.md)).

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

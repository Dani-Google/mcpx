## What

<!-- One or two sentences. -->

Fixes #

## Why

<!-- The problem this solves. Link the issue for the details. -->

## Testing

<!-- What you ran, e.g. `go test -race ./...`, and any manual check. -->

## Checklist

- [ ] Tests added or updated (a bug fix starts with a test that fails without it)
- [ ] `go test -race ./...`, `go vet ./...` and `golangci-lint run` pass
- [ ] `CHANGELOG.md` updated under `## [Unreleased]`
- [ ] README / `mcpx.yaml` updated if users see the change

## Security

Tick what applies and say how you handled it in a line or two. See "Coding standards" in [CONTRIBUTING.md](https://github.com/rohitgollarahalli/mcpx/blob/main/CONTRIBUTING.md#coding-standards).

- [ ] This change does not touch auth, policy, tool pinning, `tools/list` filtering, TLS, parsing of client or backend input, file access, or subprocesses
- [ ] If it does: unknown or unreadable input is rejected (fails closed), and there is a test for that path
- [ ] No secrets, tokens or request bodies are logged
- [ ] No new dependency, or the PR explains why one is needed
- [ ] `golangci-lint run` (with gosec) reports nothing new, and any `nolint` has a reason

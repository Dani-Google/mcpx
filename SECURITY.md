# Security Model

mcpx is a security gateway, so it should be explicit about **what it defends, how, and — just as importantly — what it does not**. This document maps the known MCP attack surface to mcpx's controls, with citations, and is honest about the limits of a deterministic proxy.

## Supported versions

Security fixes go to the latest release and to `main`. Older releases are not patched: upgrade to the latest.

| Version | Supported |
|---|---|
| latest release (currently 0.3.x) | yes |
| `main` | yes |
| older than the latest release | no |

## Reporting a vulnerability

Please report security issues privately through [GitHub Security Advisories](https://github.com/rohitgollarahalli/mcpx/security/advisories/new), not in a public issue, discussion or pull request.

Include what you found, the version or commit, how to reproduce it (a config and a request is ideal), and what an attacker gains.

What to expect:

- **Acknowledgement** within 72 hours.
- **Assessment** within 7 days: we tell you whether we can reproduce it, how severe we think it is, and what the plan is.
- **Fix** targeted within 30 days for high and critical issues; lower severity issues go into the next regular release. If a fix will take longer, we say so and why.
- **Disclosure:** we publish a GitHub advisory (with a CVE where it applies) and a `### Security` entry in the changelog when the fix is released, and credit you unless you ask us not to. Please keep the report private until then. We ask for up to 90 days from your report before public disclosure, and will agree a shorter date if the fix is out sooner.

Good-faith research on your own installation is welcome. Please do not test against systems you do not own, access other people's data, or disrupt a running service.

Dependency advisories are caught by `govulncheck` and Dependabot, and CodeQL (GitHub default setup), gosec and gitleaks run on every change. See [CONTRIBUTING.md](CONTRIBUTING.md#coding-standards) for the rules contributors follow.

## Verifying a release

Each release ships `checksums.txt` (SHA-256), a keyless [cosign](https://github.com/sigstore/cosign) signature bundle for it, an SPDX SBOM per archive, and a build provenance attestation.

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/rohitgollarahalli/mcpx/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --check --ignore-missing checksums.txt
gh attestation verify mcpx_<version>_linux_amd64.tar.gz --repo rohitgollarahalli/mcpx
```

These apply to releases made after this was added. Earlier releases have checksums only.

## Design stance

mcpx's defensible niche is **deterministic identity, integrity, and policy enforcement** — checks that are exact, fast, and not themselves bypassable by clever wording. It deliberately does **not** try to detect prompt injection in natural-language tool descriptions or tool output with regexes or an LLM, because those are bypassable and create a false sense of safety. The MCP security literature is clear that runtime-output injection "must be addressed at the agent system level," not by a content-matching proxy ([CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe), [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)).

## Threat coverage

| Attack | What it is | mcpx control | Coverage |
|---|---|---|---|
| **Rug-pull / tool mutation** | A server silently changes a tool's definition *after* the client approved it ([CVE-2025-54136](https://nvd.nist.gov/vuln/detail/CVE-2025-54136)) | **Tool integrity pinning** — SHA-256 over each tool's *full* schema on first sighting; `warn` logs drift, `enforce` drops the mutated tool | ✅ Strong (deterministic) |
| **Full-schema poisoning (FSP)** | Malicious instructions hidden in parameter names, enums, or defaults — not just the description ([CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe)) | Pinning hashes the **entire** tool object, so any schema change is caught regardless of where it hides | ✅ Strong against *changes*; see limits below |
| **Cross-server shadowing** | A poisoned tool on one server alters behavior of a trusted tool on another ([Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)) | Per-server pinning + tool-list filtering reduce the surface; a newly appearing/mutated tool is flagged | ⚠️ Partial |
| **Token passthrough** | The gateway forwards the client's token to an upstream that wasn't its intended audience | mcpx validates the token's **audience** and does not forward it; upstream credentials are separate | ✅ Strong |
| **Confused deputy** | A token issued for one party is accepted by another | **RFC 8707 audience binding** — a token is rejected unless its `aud` claim names this gateway | ✅ Strong |
| **Unauthorized tool access** | Any client calling any tool | **Policy engine** (allow/deny/read-only) + **tools/list filtering** so the model never even sees denied tools | ✅ Strong |
| **Resource exhaustion** | Hammering expensive tools; oversized request or reply bodies | Global + per-tool **rate limiting**; `limits:` caps on client request bodies (default 4 MiB, `413`) and backend replies | ✅ Good |
| **Tool-description prompt injection** | Imperative instructions embedded in a description the model reads ([Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)) | Pinning detects *changes*; least-privilege policy limits blast radius | ⚠️ Partial — see non-goals |
| **Advanced Tool Poisoning (ATPA) / runtime output injection** | Payload appears only in dynamic tool *output* or error strings ([CyberArk](https://www.cyberark.com/resources/threat-research-blog/poison-everywhere-no-output-from-your-mcp-server-is-safe)) | — | ❌ Out of scope |
| **Indirect prompt injection / lethal trifecta** | Untrusted data + sensitive data + an exfiltration channel in one agent session ([Simon Willison](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)) | — (architectural; address with least-privilege scoping at the agent layer) | ❌ Out of scope |

## OAuth 2.1 resource-server conformance

When `auth.type: oauth`, mcpx implements the resource-server obligations from the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization):

- **[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) audience validation** — a JWT is rejected unless its `aud` claim contains the configured `resource`. This is the spec's defense against token passthrough and confused-deputy.
- **[RFC 9728](https://datatracker.ietf.org/doc/html/rfc9728) Protected Resource Metadata** — published at `/.well-known/oauth-protected-resource` and advertised via `WWW-Authenticate` on `401` so clients can discover the authorization server.
- **Signature + expiry** — RS256 verified against the authorization server's JWKS; `exp` required; `iss` checked when configured.

Current limits: RS256 only (ES256/EdDSA on the roadmap); the gateway is the resource server and does not itself broker the authorization-code flow.

## Non-goals (by design)

mcpx does **not**:

- Scan tool descriptions or tool **output** for prompt injection with regex/LLM heuristics. These are bypassable and miss runtime-output attacks (ATPA). The right mitigations are least-privilege scoping and breaking the lethal trifecta at the agent layer — not gateway content matching.
- Detect a *first-seen* poisoned tool. Integrity pinning detects **changes** from a baseline; if a tool is malicious on first sighting, pinning will faithfully pin the malicious schema. Pair pinning with explicit allow-lists for tools you trust.
- Sandbox or isolate the backend MCP servers (cf. Docker MCP Gateway's container isolation). mcpx is a network gateway, not a runtime.

## Hardening checklist

- Set `auth.enabled: true` (prefer `oauth` with audience validation in production).
- Use `policy.allow_tools` (allow-list) rather than only deny-lists.
- Enable `inspection.tool_integrity: enforce` and `inspection.filter_tools_list: true`.
- Enable audit logging and ship it somewhere durable.
- Put expensive/destructive tools behind tighter per-tool rate limits.
- Terminate TLS in front of mcpx; never accept bearer tokens over plaintext.

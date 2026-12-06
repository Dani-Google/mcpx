# Security Policy

This page says how to report a vulnerability and which versions get fixes. For what mcpx defends against, and what it does not, see the [security model](docs/security-model.md).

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

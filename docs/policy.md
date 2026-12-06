# Policy and tool integrity

Policy decides which tools a client may call and with what arguments. Tool integrity pinning decides whether a tool is still the tool you approved. Both run in the gateway, before a request reaches a backend.

## Tool-Level Access Control

Set allow and deny lists per server. `read_only: true` lets clients list tools but not call them. A tool on the deny list is denied even if it is also on the allow list.

```yaml
policy:
  allow_tools: [read_file, list_directory]
  deny_tools: [write_file, delete_file]
```

With `inspection.filter_tools_list: true`, denied tools are also stripped from `tools/list` responses, so the model never sees a tool it cannot call. Filtering is per client when auth provides an identity.

### Policy fails closed

A server (or the calling client) has a policy when it sets at least one of `read_only`, `allow_tools`, `deny_tools` or `tool_rules`. An empty `policy: {}` does not count. With a policy, mcpx refuses any request it cannot read exactly as the backend would. The refusal is `400` with a JSON-RPC error, with or without inspection. Refused requests are:

- a `tools/call` whose params do not parse: `arguments` that is not an object, a `name` that is not a string or is empty, or missing params (`arguments` absent or `null` is fine)
- a batch array
- invalid UTF-8, a byte order mark, trailing data or invalid JSON
- a `jsonrpc` or `method` of the wrong type
- an `id` that is not a string or a number that fits a float64: a null, boolean, object or array id, `1e999`, or a number longer than 64 characters
- whitespace other than space, tab, CR and LF around the message
- duplicate or case-variant top-level `jsonrpc`, `id`, `method` or `params` keys

Two more rules:

- For a tool with argument rules, an argument whose name differs from a rule's only in case (`Path` for `path`), or two arguments that collide when case is ignored, is denied with `403`. Tools without rules are unaffected.
- The method and tool name are matched exactly and are not normalized. `TOOLS/CALL` or `" rm"` (leading space) will not match `deny_tools: [rm]`, so such names are only safe with a backend that also matches exactly.

With no policy and no inspection the gateway forwards requests unchanged.

The policy rules above are pinned by language-neutral test vectors in [`testdata/conformance`](../testdata/conformance/README.md): each case is a policy, the exact request bytes and the expected decision with a stable reason code. The Go test suite runs all of them, and other implementations of the policy (such as native add-ons) must pass the same set.

## Argument-Level Rules

Constrain what a tool may be called with, not just whether it may be called. Constraints (`equals`, `one_of`, `prefix`, `suffix`, `regex`, `required`) are ANDed per argument and evaluated deterministically - violations return a `403` naming the violated rule.

```yaml
policy:
  tool_rules:
    read_file:
      args:
        path: { prefix: "/data/" }
    query:
      args:
        sql: { regex: "^SELECT ", required: true }
```

Scalar values compare as strings (bools and numbers normalized); a rule that targets a non-scalar value fails closed. `prefix` is a literal check - no path canonicalization.

## Per-Client Policies

Give each caller an identity and a policy. Bearer and API-key auth accept several named credentials. OAuth takes the identity from a JWT claim (`identity_claim`, default `sub`). The effective decision is the **intersection** of the server policy and the client's override. Both must allow a call, so an override can only restrict the baseline, never widen it.

```yaml
auth:
  enabled: true
  type: bearer
  clients:
    - { name: ci-bot,  token: "ci-secret" }
    - { name: analyst, token: "analyst-secret" }

clients:
  ci-bot:
    servers:
      filesystem:
        allow_tools: [read_file]
```

Each client sees its own filtered `tools/list`, audit entries carry the client name, and the tool-call metric gains a `client` label.

## Tool Integrity Pinning

mcpx hashes the **full schema** of every tool (name, description and input schema) the first time a backend advertises it, then flags any later change. This catches **rug-pull tool mutation** ([CVE-2025-54136](https://nvd.nist.gov/vuln/detail/CVE-2025-54136)), cross-server shadowing and full-schema poisoning: attacks where a server silently rewrites a tool the client already approved.

```yaml
inspection:
  tool_integrity: enforce   # off | warn | enforce
```

- **`warn`**: log a violation to the audit trail, pass the tool through.
- **`enforce`**: log it, drop the mutated tool from `tools/list`, and refuse `tools/call` to it. A refused call gets HTTP `403` and JSON-RPC error `-32600`, is never forwarded to the backend, and is written to the audit log. The reason starts with one of two codes:
  - `tool_schema_changed`: the tool's latest advertised schema differs from its pin.
  - `tool_not_pinned`: the gateway has not seen that exact tool name in a `tools/list` reply from that server. This covers a tool the backend never listed, a call made before any `tools/list`, a renamed tool, a tool dropped from the latest list, and a different spelling (names are compared exactly, so `READ_FILE` is not `read_file`). Clients must list tools before calling them, as the MCP lifecycle expects anyway. After a gateway restart the pins are gone, so list again first.

  The check uses the most recent `tools/list` the gateway saw. A tool that is fixed back to its pinned schema is callable again after the next list. Pins are per server, not per client or session, so clients that see different tool lists from one server share one verdict. That includes the drop rule: the latest complete list from any client decides which tools are callable, so a server that answers one session with a shorter list (or an empty one) makes the omitted tools uncallable for every client until a list includes them again. A `tools/list` request whose `cursor` is not a plain string, or is spelled ambiguously, never causes a drop. Cursors that are not unique per list (such as a plain offset) can make two interleaved clients lose a drop; that errs toward keeping a tool callable until the next complete list. For the same reason a client that floods a server with first-page requests can push other clients' unfinished lists out of the gateway's memory (64 per server), which also keeps a removed tool callable until the next complete list. A `tools/list` reply with a duplicate or case-variant `nextCursor` key is blocked. A tool the backend leaves out of its latest complete `tools/list` is refused with `tool_not_pinned` until a list includes it again; it keeps its pinned hash, so it is still caught if it comes back changed. For a paginated list (`nextCursor`), the gateway drops nothing until the last page of a list that started at the first page has arrived, and a page it cannot place (for example after a restart) only adds tools. A backend that changes a tool and is never listed again is not detected: `mcpx` pins what the backend advertises, it does not re-check at call time. `warn` and `off` never refuse a call.

The baseline lives in memory. It survives config hot-reloads but is lost when the gateway restarts, so a tool that is already poisoned at the first `tools/list` after a restart is pinned as it is. For a baseline that persists, use `mcpx scan --baseline <file>` and commit the file (see [scanning](scanning.md)). Hashing is canonical (key-order independent), so legitimate re-serialization doesn't trigger false positives.

> **Scope:** pinning defends *static* tool-schema integrity, which can be checked exactly. It does not look at what a tool returns. The optional [tool result scan](security-model.md#tool-result-scan) (`inspection.tool_results`) checks `tools/call` replies for known patterns, as a best-effort filter that can be bypassed, so least-privilege scoping is still the main defence. (`mcpx scan` flags suspicious tool definitions, as a review aid; see [scanning](scanning.md).)

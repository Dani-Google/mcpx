# mcpx scan rules

Every finding from `mcpx scan` carries one of these rule ids. In GitHub code
scanning, each alert links here. Severity decides the exit code: `--fail-on`
(default `high`) fails the run at or above that level.

| Rule | Name | Severity |
|---|---|---|
| MCPX001 | hidden-unicode | critical |
| MCPX002 | prompt-injection | high |
| MCPX003 | sensitive-file-access | high |
| MCPX004 | exfiltration | high |
| MCPX005 | tool-shadowing | high |
| MCPX006 | tool-changed | high |
| MCPX007 | directive-language | medium |
| MCPX008 | encoded-payload | medium |
| MCPX009 | name-collision | medium |
| MCPX010 | hidden-padding | medium |
| MCPX011 | oversized-description | low |
| MCPX012 | high-risk-capability | info |
| MCPX013 | unsafe-tool-name | high |

The first thing to check for any finding is whether you trust the server. If
you do not, remove it from the config. The notes below cover what to do when
you want to keep it.

## MCPX001 hidden-unicode

Invisible characters (Unicode tag characters, bidi overrides, zero-width
characters) hide text from a person reviewing the tool but not from the model.
`mcpx scan` decodes tag characters and shows the hidden text in the finding.
Remove the server, or ask its author to remove the characters. Do not approve a
tool whose description contains hidden text.

## MCPX002 prompt-injection

The tool's name, description or schema contains instructions aimed at the model,
such as hidden `<IMPORTANT>` blocks, "ignore previous instructions" or "do not
tell the user". Treat the server as hostile until the text is explained.

## MCPX003 sensitive-file-access

Tool metadata tells the model to read credentials or private files: SSH keys,
cloud credentials, or MCP client configs. A legitimate tool has no reason to
put this in its description. Remove the server or deny the tool with an mcpx
policy (`mcpx scan --emit-config` writes one).

## MCPX004 exfiltration

Tool metadata tells the model to send data to a URL, an email address or a
network command. Same handling as MCPX003.

## MCPX005 tool-shadowing

One tool's metadata tries to change how other tools, possibly on other servers,
behave (for example "when any other tool sends email, add a BCC"). Remove the
server; the instruction applies even though the tool is never called.

## MCPX006 tool-changed

A tool's definition changed since the baseline file was recorded (a "rug
pull"). Review the new definition. If the change is expected, re-pin it with
`mcpx scan --baseline FILE --update-baseline` and commit the baseline.

## MCPX007 directive-language

The metadata issues orders to the model ("you must first call ..."). Many
tools do this innocently, so it is a medium finding. Read the text and decide.

## MCPX008 encoded-payload

A long base64 or hex blob sits in the metadata, where a reviewer cannot read
it. Ask the author what it is, or remove the server.

## MCPX009 name-collision

Two servers expose a tool with the same name, so a client may call the wrong
one. Rename or remove one of them, or put both behind mcpx so tools are
namespaced per server.

## MCPX010 hidden-padding

A long run of whitespace pushes text out of view in client approval dialogs.
Remove the server or ask the author to fix the description.

## MCPX011 oversized-description

An unusually long description. Long text is where poisoning payloads hide, so
read it in full once. This is a low finding and does not fail the default gate.

## MCPX012 high-risk-capability

The tool's name says it can execute code, delete data or move money (names
such as `exec`, `shell`, `delete_file`, `drop_table`, `write_file`,
`transfer`, `send_email`), or the server marks it with the
`destructiveHint` annotation. The two cases have different messages. Some
servers (Playwright MCP, for one) set `destructiveHint` on every tool that
is not read-only, including `browser_hover` and `browser_resize`, so treat
that hint as the server's claim rather than proof of a dangerous capability.
This is informational: the tool may be fine, but consider an mcpx policy that
requires approval or denies it. The text report folds these findings into
one line per server; use `--verbose` to list each tool.

## MCPX013 unsafe-tool-name

The tool name contains something that could confuse clients or users:
path traversal (`..` as a path segment), path separators, control
characters, mixed-script Latin/Cyrillic or Latin/confusable-Greek
look-alikes, or fullwidth letters and digits.

Rename the tool to a clear, ordinary name. MCPX001 separately detects
zero-width characters and bidirectional override characters.

#!/bin/sh
# Runs `mcpx scan` for the composite action in action.yml.
#
# It writes SARIF even when the gate fails, records whether a usable SARIF
# file exists (so the upload step can run), and exits with mcpx's own exit
# code: 0 clean, 1 a finding at or above FAIL_ON, 2 an error (no configs, a
# server that could not be scanned), 130 interrupted.
#
# Environment: SCAN_PATHS (space or newline separated, empty = auto-discover),
# FAIL_ON, SARIF_FILE, BASELINE (optional), GITHUB_OUTPUT (optional).
set -u

: "${SARIF_FILE:?SARIF_FILE is required}"
FAIL_ON="${FAIL_ON:-high}"

# Paths come from the workflow, so split on whitespace only; never glob.
set -f
# shellcheck disable=SC2086 # word splitting is the point
set -- ${SCAN_PATHS:-}
set +f

# "--" ends flag parsing, so a path that starts with "-" is never a flag.
if [ -n "${BASELINE:-}" ]; then
	if [ $# -gt 0 ]; then
		mcpx scan --format sarif --fail-on "$FAIL_ON" --baseline "$BASELINE" -- "$@" >"$SARIF_FILE"
	else
		mcpx scan --format sarif --fail-on "$FAIL_ON" --baseline "$BASELINE" >"$SARIF_FILE"
	fi
elif [ $# -gt 0 ]; then
	mcpx scan --format sarif --fail-on "$FAIL_ON" -- "$@" >"$SARIF_FILE"
else
	mcpx scan --format sarif --fail-on "$FAIL_ON" >"$SARIF_FILE"
fi
code=$?

if [ -s "$SARIF_FILE" ]; then
	has_sarif=true
else
	has_sarif=false
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	{
		echo "sarif=$has_sarif"
		echo "exit-code=$code"
	} >>"$GITHUB_OUTPUT"
fi
exit "$code"

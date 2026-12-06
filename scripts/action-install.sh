#!/bin/sh
# Installs mcpx for the composite action in action.yml.
#
# Environment: MCPX_VERSION_INPUT (vX.Y.Z[-suffix], or "source"), ACTION_PATH
# (the action checkout), BIN_DIR (where the binary goes).
set -eu

version="${MCPX_VERSION_INPUT:-}"
if [ -z "$version" ]; then
	echo "mcpx action: the version input is empty; use a release such as v0.3.0, or 'source'" >&2
	exit 1
fi
if [ "$version" != "source" ]; then
	# grep matches line by line, so reject line breaks first.
	if [ "$(printf '%s' "$version" | tr -d '\n\r')" != "$version" ] ||
		! printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'; then
		echo "mcpx action: invalid version '$version'; want vX.Y.Z or 'source'" >&2
		exit 1
	fi
fi

: "${ACTION_PATH:?ACTION_PATH is required}"
: "${BIN_DIR:?BIN_DIR is required}"
mkdir -p "$BIN_DIR"
if [ "$version" = "source" ]; then
	(cd "$ACTION_PATH" && go build -trimpath -o "$BIN_DIR/mcpx" ./cmd/mcpx)
else
	MCPX_VERSION="$version" INSTALL_DIR="$BIN_DIR" sh "$ACTION_PATH/install.sh"
fi

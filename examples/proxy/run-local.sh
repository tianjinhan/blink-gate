#!/usr/bin/env bash
# One-command local run without Docker: put blink-gate in front of an existing
# web server. Usage: ./run-local.sh http://127.0.0.1:8080 [listen_addr]
set -euo pipefail
UPSTREAM="${1:-http://127.0.0.1:8080}"
LISTEN="${2:-127.0.0.1:9100}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${BLINK_BIN:-blink}"
CLEANUP_BIN=""
if ! command -v "$BIN" >/dev/null 2>&1 && [ ! -x "$BIN" ]; then
  if [ -f "$DIR/../../go.mod" ] && command -v go >/dev/null 2>&1; then
    BIN="$(mktemp -t blink-local)"
    CLEANUP_BIN="$BIN"
    (cd "$DIR/../.." && go build -o "$BIN" ./cmd/blink)
  else
    echo "blink binary not found: download a release from https://github.com/tianjinhan/blink-gate/releases or install Go" >&2
    exit 1
  fi
fi
KEY_FILE="$(mktemp)"
trap 'rm -f "$KEY_FILE" ${CLEANUP_BIN:+"$CLEANUP_BIN"}' EXIT INT TERM
openssl rand -hex 32 > "$KEY_FILE"
"$BIN" serve \
  -proxy-upstream="$UPSTREAM" \
  -listen="$LISTEN" \
  -policy="$DIR/policy.yaml" \
  -challenge-key-file="$KEY_FILE" \
  -log=-

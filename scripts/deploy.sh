#!/usr/bin/env bash
# Build for linux/amd64, copy the binary and policy to a host, restart the unit.
# It does not touch nginx: wiring is a one-time step, see examples/.
#
#   SSH_HOST=me@example.com bash scripts/deploy.sh
set -euo pipefail

: "${SSH_HOST:?set SSH_HOST, e.g. SSH_HOST=me@example.com}"
GO_BIN="${GO_BIN:-$(dirname "$(command -v go)")}"
VER="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
OUT="dist/blink-linux-amd64"
POLICY="${POLICY:-examples/policy.min.yaml}"

export PATH="$GO_BIN:$PATH"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0

echo "==> build $VER"
mkdir -p dist
go build -trimpath -ldflags "-s -w -X main.version=$VER" -o "$OUT" ./cmd/blink

echo "==> upload"
scp -q "$OUT" "$SSH_HOST:/tmp/blink"
scp -q "$POLICY" "$SSH_HOST:/tmp/blink-policy.yaml"

echo "==> install and restart"
ssh "$SSH_HOST" "bash -s" <<REMOTE
set -e
sudo install -m 0755 -o root -g root /tmp/blink /usr/local/bin/blink
sudo install -m 0640 -o root -g blink /tmp/blink-policy.yaml /etc/blink/policy.yaml
sudo systemctl restart blink
sleep 1
systemctl is-active blink
curl -s -m 3 http://127.0.0.1:9100/healthz; echo
REMOTE
echo "==> done. log: sudo tail -f /var/log/blink/decisions.jsonl"

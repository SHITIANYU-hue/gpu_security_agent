#!/bin/bash
# Installs the exact OpenCode build we test with into vendor/. Linux x86-64. Nothing else needs installing.
set -euo pipefail
cd "$(dirname "$0")"
V=1.19.6
SUM=aab0a58cd7fc5a1f17495b76c08e79989d331653d8b63156aca2f6e9e36d1173
mkdir -p vendor
if ! echo "$SUM  vendor/opencode" | sha256sum -c --status 2>/dev/null; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  curl -fsSL "https://github.com/anomalyco/opencode/releases/download/v$V/opencode-linux-x64.tar.gz" | tar xz -C "$T"
  echo "$SUM  $T/opencode" | sha256sum -c --quiet
  install -m 755 "$T/opencode" vendor/opencode
fi
docker info >/dev/null || { echo "Docker is not running or not accessible"; exit 1; }
docker image inspect python:3.11-slim >/dev/null 2>&1 || docker pull -q python:3.11-slim
echo "ready: OpenCode $V in vendor/opencode"

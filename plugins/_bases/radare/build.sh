#!/usr/bin/env bash
# Build `xbin-radare:latest`: radare2 + r2pipe + the shared radare_helpers.py.
# The radare2 plugins whose Dockerfile says `FROM xbin-radare:latest` need it.
# Usage: plugins/_bases/radare/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${XBIN_RADARE_IMAGE:-xbin-radare:latest}"
echo "[+] Building $IMAGE ..."
docker build -f "$HERE/Dockerfile.base" -t "$IMAGE" "$HERE"
echo "[+] Built $IMAGE."

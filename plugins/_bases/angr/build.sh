#!/usr/bin/env bash
# Build `xbin-angr:latest`: angr + the shared angr_helpers.py.
# The angr plugins whose Dockerfile says `FROM xbin-angr:latest` need it.
# Usage: plugins/_bases/angr/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${XBIN_ANGR_IMAGE:-xbin-angr:latest}"
echo "[+] Building $IMAGE ..."
docker build -f "$HERE/Dockerfile.base" -t "$IMAGE" "$HERE"
echo "[+] Built $IMAGE."

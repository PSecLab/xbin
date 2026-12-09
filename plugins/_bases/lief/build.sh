#!/usr/bin/env bash
# Build `xbin-lief:latest`: LIEF + pyelftools + the shared lief_helpers.py.
# The plugins whose Dockerfile says `FROM xbin-lief:latest` need it.
# Usage: plugins/_bases/lief/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${XBIN_LIEF_IMAGE:-xbin-lief:latest}"
echo "[+] Building $IMAGE ..."
docker build -f "$HERE/Dockerfile.base" -t "$IMAGE" "$HERE"
echo "[+] Built $IMAGE."

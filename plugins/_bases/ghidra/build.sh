#!/usr/bin/env bash
# Build `xbin-ghidra:latest`: Ghidra + PyGhidra + the shared ghidra_helpers.py.
# The Ghidra plugins (plugins/*/ghidra/) build FROM it, so run this before
# starting any of them. No license or submodule needed.
# Usage: plugins/_bases/ghidra/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${XBIN_GHIDRA_IMAGE:-xbin-ghidra:latest}"
echo "[+] Building $IMAGE ..."
docker build -f "$HERE/Dockerfile.base" -t "$IMAGE" "$HERE"
echo "[+] Built $IMAGE. The Ghidra plugins build FROM this image."

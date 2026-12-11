#!/usr/bin/env bash
# Build `xbin-verification:latest`: capstone + unicorn + pyelftools + the shared
# verification helpers. The verifier and ranker plugins whose Dockerfile says
# `FROM xbin-verification:latest` need it.
# Usage: plugins/_bases/verification/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${XBIN_VERIFICATION_IMAGE:-xbin-verification:latest}"
echo "[+] Building $IMAGE ..."
docker build -f "$HERE/Dockerfile.base" -t "$IMAGE" "$HERE"
echo "[+] Built $IMAGE."

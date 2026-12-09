"""Preflight checks owned by the `xbin-ghidra:latest` base image.

Discovered and run by `xbin_orchestrator/preflight.py`, which passes a context
object carrying the shared helpers -- so this module imports nothing from the core.
"""
import os

IMAGE = os.environ.get("XBIN_GHIDRA_IMAGE", "xbin-ghidra:latest")
_BUILD = "plugins/_bases/ghidra/build.sh"


def checks(tier, ctx):
    # Not required for any tier: the plugins on this base are optional
    # analyses, so a missing image is a warning, never a blocker.
    rc, _ = ctx.run(["docker", "image", "inspect", IMAGE], timeout=15)
    return [ctx.Check(f"{IMAGE} image", ctx.PASS if rc == 0 else ctx.WARN,
                      "present" if rc == 0 else f"missing -> {_BUILD}", required=False)]

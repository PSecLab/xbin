"""Preflight checks owned by the `xbin-verification:latest` base image.

Discovered and run by `xbin_orchestrator/preflight.py`, which passes a context
object carrying the shared helpers -- so this module imports nothing from the core.
"""
import os

IMAGE = os.environ.get("XBIN_VERIFICATION_IMAGE", "xbin-verification:latest")
_BUILD = "plugins/_bases/verification/build.sh"


def checks(tier, ctx):
    # Verification is best effort: without the image the verifiers cannot
    # start and every plan reports them unavailable. A warning, not a blocker.
    rc, _ = ctx.run(["docker", "image", "inspect", IMAGE], timeout=15)
    return [ctx.Check(f"{IMAGE} image", ctx.PASS if rc == 0 else ctx.WARN,
                      "present" if rc == 0 else f"missing -> {_BUILD}", required=False)]

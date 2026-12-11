"""API-call support for capabilities. Runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/function_capabilities/capability_validator
"""
import os
import sys
import types

import pytest

pytest.importorskip("elftools")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

pytest.importorskip("capstone")
import capability_validator as cv  # noqa: E402


def run(caps, calls):
    return {r["scope"]["capability"]: (v, r)
            for _, v, r in cv.check_capabilities(0x1000, [("h", {"capabilities": caps})], calls, {})}


def test_api_call_supports_and_nothing_refutes():
    res = run([{"name": "create process", "namespace": "host-interaction/process/create"},
               {"name": "send data on socket", "namespace": "communication/socket/send"},
               {"name": "encrypt data using RC4", "namespace": "data-manipulation/encryption/rc4"},
               {"name": "contain loop"}],
              {"execve": "0x1010: call 0x2040"})
    verdicts = {k: (v, r["reason_code"]) for k, (v, r) in res.items()}
    assert verdicts["create process"] == ("PASS", "CALLS_API")
    assert verdicts["send data on socket"] == ("ABSTAIN", "NO_API_EVIDENCE")
    assert verdicts["contain loop"] == ("ABSTAIN", "NO_RULE")
    assert all(v != "FAIL" for v, _ in verdicts.values())
    assert res["create process"][1]["scope"]["kind"] == "subclaim"


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="needs /bin/ls")
def test_calls_through_got_resolve_to_imports():
    from vcheck import _open
    from velf import ElfFacts
    f = ElfFacts.open("/bin/ls")
    _, dec, _, _ = _open("/bin/ls")
    calls, _ = cv.ImportCalls(f, dec).calls(dec, f.entry)
    assert "__libc_start_main" in calls

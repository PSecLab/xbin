"""The decompilation dispatcher. Runs without Docker or an orchestrator:

    python -m pytest plugins/decompilation/decompilation_validator
"""
import hashlib
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import decompilation_validator as dv  # noqa: E402

PSEUDO = "undefined8 FUN_00101139(int param_1)\n{\n  if (param_1 < 0x10) { return 0; }\n  return 1;\n}\n"


def rows(data, **kw):
    return {(r["check_id"], r["scope"].get("claim")): (v, r) for _, v, r in dv.check_source(0x1139, [("h", data)], **kw)}


def test_noncompilable_pseudocode_is_unavailable_without_repair():
    for enabled in (False, True):
        v, r = rows({"source": PSEUDO, "language": "c"}, compile_enabled=enabled)[(dv.CHECK, None)]
        assert v == "ABSTAIN" and r["reason_code"] in ("NO_EXECUTABLE_REPRESENTATION", "DECLARATIONS_INCOMPLETE")
        assert r["scope"]["kind"] == "payload"


def test_bind_export_cannot_certify_unrelated_text():
    julia = {"language": "julia", "source": "module BINDProgram end", "entry": "BINDProgram.evaluate"}
    res = rows({"source": PSEUDO, "programs": [julia]})
    v, r = res[("decompilation.export_binding", None)]
    assert v == "ABSTAIN" and r["reason_code"] == "EXPORT_NOT_BOUND_TO_SOURCE"
    assert res[(dv.CHECK, None)][1]["reason_code"] == "NO_EXECUTABLE_REPRESENTATION"


def test_llm_assertion_without_source_binding_is_not_tested():
    claim = {"property": "return_value_for_case", "expected": 0, "case": {"param_1": 16}}
    v, r = rows({"source": PSEUDO, "claims": [claim]})[("decompilation.claim", "return_value_for_case")]
    assert v == "ABSTAIN" and r["reason_code"] == "UNBOUND_SOURCE_CLAIM"
    bound = dict(claim, source_binding={"source_sha256": hashlib.sha256(PSEUDO.encode()).hexdigest(), "span": [2, 3]})
    v, r = rows({"source": PSEUDO, "claims": [bound]})[("decompilation.claim", "return_value_for_case")]
    assert r["reason_code"] == "ORIGINAL_REPLAY_UNAVAILABLE"


def test_nothing_fails():
    assert all(v == "ABSTAIN" for v, _ in rows({"source": PSEUDO, "claims": [{"property": "x"}]}).values())

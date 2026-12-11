"""Program and replay-selection checks. The runtime tests need Julia (BIND's,
via ``XBIN_JULIA`` or ``BIND_DEPS``) and are skipped without it:

    docker run --rm -v "$PWD":/repo -w /repo -e XBIN_JULIA=... xbin-verification:latest \\
        python -m pytest plugins/equation_recovery/model_validator
"""
import hashlib
import os
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import model_validator as mv  # noqa: E402

TARGET = "ab" * 32


def program(body, target=TARGET, iface="piecewise_scalar"):
    """A standalone module with BIND's export contract (MANIFEST + evaluate)."""
    return ("module BINDProgram\nexport evaluate, MANIFEST\n"
            f'const MANIFEST=Dict{{String,Any}}("target_sha256"=>"{target}","interface"=>"{iface}")\n'
            f"function evaluate(args...)\n    x=Float32[args...]\n    {body}\nend\nend\n")


MODEL = {"kind": "piecewise", "inputs": [{"name": "x0", "type": "float32"}, {"name": "x1", "type": "float32"}],
         "outputs": [{"name": "y0", "type": "float32"}],
         "pieces": [{"guard": {"input_bounds": [[-4.0, 4.0], [-2.0, 2.0]]}, "expression": "x0 - x1"}]}


def cand(body, **kw):
    src = program(body, **kw)
    return {"model": MODEL, "programs": [{"language": "julia", "source": src, "entry": "BINDProgram.evaluate",
                                          "fidelity": "exact", "manifest": {"target_sha256": kw.get("target", TARGET)}}],
            "validation": {"status": "validated"}}


def by(rows):
    return {(hid, r["check_id"]): (v, r) for hid, v, r in rows}


def test_seed_cases_stay_in_the_domain():
    cases = mv.seed_cases(MODEL)
    assert 8 < len(cases) <= mv.MAX_SEEDS and len(set(cases)) == len(cases)
    assert all(-4 <= a <= 4 and -2 <= b <= 2 for a, b in cases)
    assert (-4.0, -2.0) in cases and (4.0, 2.0) in cases


def test_binding_and_no_runtime():
    rows = by(mv.check_item(TARGET, 0x1000, [("h0", cand("x[1]-x[2]")), ("h1", cand("x[1]", target="cd" * 32))],
                            julia=None))
    assert rows[("h0", "equation.program_binding")][0] == "PASS"
    v, r = rows[("h1", "equation.program_binding")]
    assert v == "FAIL" and r["scope"]["kind"] == "payload"
    v, r = rows[("h0", "equation.program_runs")]
    assert v == "ABSTAIN" and r["reason_code"] == "CANDIDATE_RUNTIME_UNAVAILABLE"
    v, r = rows[("h0", "equation.original_replay")]
    assert v == "ABSTAIN" and r["reason_code"] == "ORIGINAL_REPLAY_UNAVAILABLE"
    assert "FunctionExecutor" in r["summary"]
    assert r["coverage"]["producer_validation"]["independent"] is False


def test_digest_mismatch_and_modelica():
    c = cand("x[1]")
    c["programs"][0]["sha256"] = hashlib.sha256(b"other").hexdigest()
    c["programs"].append({"language": "modelica", "source": "model M end M;", "fidelity": "approximate"})
    rows = by(mv.check_item(TARGET, 0x1000, [("h0", c)], julia=None))
    assert rows[("h0", "equation.program_binding")][1]["reason_code"] == "SOURCE_DIGEST_MISMATCH"


JULIA = mv.julia_executable()


@pytest.mark.skipif(JULIA is None, reason="no Julia runtime configured")
def test_programs_run_unchanged_and_disagreement_selects_cases():
    rows = mv.check_item(TARGET, 0x1000, [("good", cand("x[1]-x[2]")), ("square", cand("x[1]*x[1]-x[2]")),
                                          ("broken", cand("undefined_thing(x)"))], julia=JULIA, timeout=120)
    res = by(rows)
    v, r = res[("good", "equation.program_runs")]
    assert v == "PASS" and r["witness"]["outputs"][0][0] in ("ok", "err")
    assert res[("square", "equation.program_runs")][0] == "PASS"
    replay = res[("good", "equation.original_replay")][1]
    chosen = replay["coverage"]["selected_cases"]
    top = [c for c in chosen if c["why"] == "disagreement"]
    # x0 - x1 and x0^2 - x1 agree only where x0 in {0, 1}: the chosen cases are where they differ
    assert top and all(float(c["inputs"][0]) not in (0.0, 1.0) for c in top)
    assert any(c["why"].startswith("reserved") for c in chosen)


@pytest.mark.skipif(JULIA is None, reason="no Julia runtime configured")
def test_unsupported_interface_loads_but_is_not_invoked():
    c = cand("x[1]", iface="learned_binary_control_graph")
    v, r = by(mv.check_item(TARGET, 0x1000, [("h0", c)], julia=JULIA, timeout=120))[("h0", "equation.program_runs")]
    assert v == "ABSTAIN" and r["reason_code"] == "EXPORT_INVOCATION_UNAVAILABLE" and r["coverage"]["loaded"]


@pytest.mark.skipif(JULIA is None, reason="no Julia runtime configured")
def test_guarded_function_exports_bind_their_own_registers():
    src = ("module BINDProgram\nexport evaluate, MANIFEST\n"
           f'const MANIFEST=Dict{{String,Any}}("target_sha256"=>"{TARGET}","interface"=>"guarded_function")\n'
           "function evaluate(args...; memory=Dict{UInt32,Any}(), sp=UInt32(0), fpscr=UInt32(0))\n"
           "    x=Float32[args...]\n    return (result=max(x[1], x[2]), memory=memory)\nend\nend\n")
    data = {"model": dict(MODEL, kind="guarded_function", pieces=None, domain=[[-4.0, 4.0], [-2.0, 2.0]]),
            "programs": [{"language": "julia", "source": src, "manifest": {"target_sha256": TARGET}}]}
    v, r = by(mv.check_item(TARGET, 0x1000, [("h0", data)], julia=JULIA, timeout=120))[("h0", "equation.program_runs")]
    assert v == "PASS" and r["witness"]["outputs"][0][0] == "val"

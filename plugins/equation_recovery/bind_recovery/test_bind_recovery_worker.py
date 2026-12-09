"""The BIND -> standard conversion, on a real BIND result (the PID demo's
`blend` helper, trimmed). Runs without BIND, Docker or an orchestrator:

    pytest plugins/equation_recovery/bind_recovery
"""
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path[:0] = [HERE, os.path.join(REPO, "src", "xbin_orchestrator")]
if "xbin" not in sys.modules:                  # the SDK needs grpc; the converter does not
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import standards  # noqa: E402
import bind_recovery_worker as w  # noqa: E402

JULIA = """module M_cx_8f12
function cx_a0a8(a0::Float32, a1::Float32)
    t0 = *(a1, a0)
    isfinite(t0) || return Float32(NaN)
    return isfinite(t0) ? t0 : Float32(NaN)
end
function cx_8f12(a0::Float32, a1::Float32, a2::Float32)
    t0 = -(reinterpret(Float32, 0x3f800000), a2)
    isfinite(t0) || return Float32(NaN)
    t2 = cx_a0a8(t0, a1)
    isfinite(t2) || return Float32(NaN)
    t4 = *(a2, a0)
    isfinite(t4) || return Float32(NaN)
    t6 = +(t2, t4)
    isfinite(t6) || return Float32(NaN)
    return isfinite(t6) ? t6 : Float32(NaN)
end
const entry = cx_8f12
end
"""
NODE = {"id": "region_080000be", "label": "blend", "address": 134217918, "state": "recovered",
        "scope": "Validated piecewise scalar result in its declared domain."}
BINDINGS = [{"name": f"x{i}", "offset": 4 * i, "precision": 32, "storage": "register", "storage_name": "d0"}
            for i in range(3)]
DETAIL = {"programs": [{
    "component_id": "cx_8f12", "julia": JULIA, "path_signature": "ab12",
    "guards": {"input_bounds": [[-8.9, 8.8], [-2.8, 2.9], [0.2, 0.8]], "input_indices": [0, 1, 2],
               "controls": {"arm_fpscr_control": 0},
               "predicate": {"branches": [], "instructions": [{"address": 134217918, "bytes": "08b5", "size": 2}]}},
    "input_bindings": BINDINGS,
    "output_binding": {"name": "y0", "offset": 0, "precision": 32, "storage": "register", "storage_name": "d0"},
    "validation": {"status": "validated_piecewise_scalar",
                   "reports": {"final": {"counts": {"passed": 134, "failed": 0}, "passed": True}}},
    "library": "/home/someone/bind/artifacts/region_080000be/library",
}], "unresolved": [], "memory": None}
PROGRAM = {"source": "module BINDProgram\nend\n", "manifest": {"target_sha256": "ba52", "selected": "region_080000be"}}


def test_component_renders_as_one_expression_with_dependencies_inlined():
    assert w.render_component(JULIA, "cx_8f12", ["x0", "x1", "x2"]) == "(x1 * (1.0 - x2)) + (x2 * x0)"
    assert w.render_component(JULIA, "cx_a0a8") == "a1 * a0"
    assert w.render_component(JULIA, "cx_missing") is None


def test_a_recovered_function_becomes_a_standard_result():
    key, data, confidence = w.to_standard(NODE, DETAIL, PROGRAM)
    checked = standards.check("equation_recovery", key, data)
    assert not checked.errors and not checked.warnings
    assert checked.item_key == "0x80000be" and confidence == 1.0
    assert data["recovered_expression"] == "y0 = (x1 * (1.0 - x2)) + (x2 * x0)"
    model = data["model"]
    assert model["kind"] == "piecewise"
    assert [s["type"] for s in model["inputs"]] == ["float32"] * 3
    assert model["inputs"][1]["location"] == "register:d0+4"
    assert model["pieces"][0]["expression"] == "(x1 * (1.0 - x2)) + (x2 * x0)"
    assert data["programs"][0]["fidelity"] == "exact" and data["validation"]["pieces"][0]["status"]
    # The claim is the model: portable, and blind to evidence.
    assert "/home/" not in repr(standards.claim("equation_recovery", checked.data))
    again = dict(data, programs=[{"language": "julia", "source": "different"}], explanation="other words")
    assert standards.hypothesis_id("equation_recovery", again, key) == \
        standards.hypothesis_id("equation_recovery", data, key)


def test_functions_without_a_model_are_skipped():
    assert w.to_standard(NODE, {"programs": []}, None) is None


def test_profile_is_found_by_binary_digest(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "other.bind.json").write_text('{"target_sha256": "00"}')
    (tmp_path / "a" / "fw.elf.bind.json").write_text('{"target_sha256": "ba52"}')
    assert w.find_profile("ba52", [str(tmp_path)]) == str(tmp_path / "a" / "fw.elf.bind.json")
    assert w.find_profile("ffff", [str(tmp_path)]) is None


def test_infix_squares_literals_and_builtins_render():
    julia = """function cx_d(a0::Float32, a1::Float32)
    t0 = /(a1, reinterpret(Float32, 0x40000000))
    t2 = abs(t0)
    t4 = (t2 * t2)
    t6 = -(a0, Float32(0.5))
    t8 = +(t4, t6)
    return isfinite(t8) ? t8 : Float32(NaN)
end"""
    assert w.render_component(julia, "cx_d", ["u", "v"]) == "(abs((v / 2.0)) * abs((v / 2.0))) + (u - 0.5)"


def test_a_connected_model_is_a_state_transition_over_registers_and_memory():
    stage = dict(DETAIL["programs"][0], projection="y0")
    detail = {"programs": [stage], "memory": {"root_domain": {"r0": [0, 4]}, "control_graph": [[134218042, 134218100]],
                                              "checks": [{"mode": "free_running", "passed": 60, "failed": 0}]}}
    key, data, _ = w.to_standard(dict(NODE, id="region_0800013a", address=134218042), detail, None)
    checked = standards.check("equation_recovery", key, data)
    assert not checked.errors
    model = data["model"]
    assert model["kind"] == "state_transition"
    assert model["inputs"] == model["outputs"] == [{"name": "state", "type": "uint32", "location": "registers+memory"}]
    assert data["validation"]["checks"][0]["mode"] == "free_running"
    assert data["recovered_expression"].startswith("state' = step(state)")


# --------------------------------------------------------------------------- #
# Modelica
# --------------------------------------------------------------------------- #
import shutil  # noqa: E402
import subprocess  # noqa: E402

import modelica_export as mo  # noqa: E402
import pytest  # noqa: E402

F32 = [{"name": f"x{i}", "type": "float32", "location": f"register:s{i}"} for i in range(3)]
Y = [{"name": "y0", "type": "float32", "location": "register:s0"}]


def _branch(cond, left, right, taken):
    return {"condition": cond, "left": ["input_bits", left], "right": ["input_bits", right], "taken": taken}


# saturate(x, lo, hi), as BIND recovered it: three paths split by two VFP compares.
SATURATE = {"kind": "piecewise", "inputs": F32, "outputs": Y, "pieces": [
    {"expression": "x1", "guard": {"input_bounds": [[-109, 126], [-4, -1], [1, 4]],
                                   "predicate": {"branches": [_branch("mi", 0, 1, True)]}}},
    {"expression": "x2", "guard": {"predicate": {"branches": [_branch("mi", 0, 1, False), _branch("gt", 0, 2, True)]}}},
    {"expression": "x0", "guard": {"predicate": {"branches": [_branch("mi", 0, 1, False), _branch("gt", 0, 2, False)]}}},
]}
BLEND = {"kind": "piecewise", "inputs": F32, "outputs": Y,
         "pieces": [{"expression": "(x1 * (1.0 - x2)) + (x2 * x0)", "guard": {}}]}
SMOOTH_IN = [{"name": r, "type": "float32", "location": f"register:{r}"} for r in ("s0", "s1", "s2")] + \
            [{"name": "r0", "type": "uint32", "location": "register:r0"}]


def _call(addr, *args):
    return ["call", addr, list(args), ["reg", "sp"], ["reg", "fpscr"]]


S = [["reg", "s0"], ["reg", "s1"], ["reg", "s2"]]
SMOOTH = {"kind": "guarded_function", "inputs": SMOOTH_IN, "outputs": [{"name": "s0", "type": "float32",
                                                                         "location": "register:s0"}],
          "domain": {"controls": {"r0": [0, 1, 2, 3]}}, "paths": [
    {"guard": {"constraints": [{"condition": ["zero", ["reg", "r0"], True], "expected": True}]},
     "body": {"result": ["reg", "s0"], "writes": [], "calls": []}},
    {"guard": {"constraints": [{"condition": ["zero", ["reg", "r0"], True], "expected": False}]},
     "body": {"result": _call(0x20, _call(0x10, *S, ["sub32", ["reg", "r0"], ["const", 1]]), S[1], S[2]),
              "writes": [], "calls": []}},
]}
MODELS = {0x30: ("saturate", SATURATE), 0x20: ("blend", BLEND), 0x10: ("recursive_smooth", SMOOTH),
          0x40: ("step", {"kind": "state_transition", "inputs": [], "outputs": []})}


def test_guards_become_an_if_elseif_else_chain():
    src = mo.generate({0x30: MODELS[0x30]}, "P")[0x30]["source"]
    assert "if x0 < x1 then" in src and "elseif x0 > x2 then" in src and "\n      y0 := x0;" in src
    assert "assert(false" not in src                   # the split is complete
    assert "validated in [-109, 126]" in src


def test_recursion_and_calls_pull_callees_into_the_package():
    out = mo.generate(MODELS, "P")
    src = out[0x10]["source"]
    assert out[0x10]["entry"] == "P.recursive_smooth" and out[0x10]["fidelity"] == "approximate"
    assert "y := blend(recursive_smooth(s0, s1, s2, (r0 - 1)), s1, s2);" in src
    assert "function blend" in src and "function saturate" not in src
    assert "unsupported" in out[0x40] and "control flow" in out[0x40]["unsupported"]


def test_what_cannot_be_said_in_modelica_is_refused_not_invented():
    odd = dict(BLEND, pieces=[{"expression": "reinterpret(x0)", "guard": {}}])
    assert "operator" in mo.generate({1: ("odd", odd)}, "P")[1]["unsupported"]
    caller = dict(SMOOTH, paths=[{"guard": {"constraints": []}, "body": {"result": _call(0x99, *S), "writes": []}}])
    assert "no Modelica model" in mo.generate({1: ("c", caller)}, "P")[1]["unsupported"]


@pytest.mark.skipif(not shutil.which("omc"), reason="OpenModelica (omc) not installed")
def test_openmodelica_compiles_and_evaluates_it(tmp_path):
    out = mo.generate(MODELS, "P")
    (tmp_path / "s.mo").write_text(out[0x10]["source"])
    (tmp_path / "t.mo").write_text(out[0x30]["source"].replace("package P", "package Q").replace("end P;", "end Q;"))
    (tmp_path / "run.mos").write_text('loadFile("s.mo"); loadFile("t.mo");\n'
                                      "P.recursive_smooth(2.0, 1.0, 0.25, 2);\n"
                                      "Q.saturate(-9.0, -4.0, 4.0); Q.saturate(9.0, -4.0, 4.0); Q.saturate(1.5, -4.0, 4.0);\n"
                                      "getErrorString();\n")
    lines = subprocess.run(["omc", "run.mos"], cwd=tmp_path, capture_output=True, text=True,
                           timeout=300).stdout.split()
    assert lines[:2] == ["true", "true"]
    assert [float(v) for v in lines[2:6]] == [1.0625, -4.0, 4.0, 1.5]
    assert lines[6] == '""'

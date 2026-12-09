"""The standard result formats of the known categories (standards.py).

Unit tests of the format itself, then the orchestrator enforcing it over the
real gRPC + Redis path.
"""
import json
import time

import pytest
import requests

from xbin.sdk import Worker
from xbin_orchestrator import standards as st


# --------------------------------------------------------------------------- #
# The format
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("raw, canonical", [
    ("0x00401000", "0x401000"), ("0X401000", "0x401000"), (" 0x0 ", "0x0"),
    (4198400, "0x401000"), ("401000", None), ("main", None), (-1, None), (True, None), ("0x", None),
])
def test_canonical_address(raw, canonical):
    assert st.canonical_address(raw) == canonical


def test_every_known_category_is_described():
    described = st.describe()["categories"]
    assert set(described) == {"function_boundary", "cfg_generation", "signature_matching",
                              "symbol_matching", "equation_recovery"}
    for spec in described.values():
        assert spec["question"] and spec["claim"] and spec["fields"]


def test_unknown_category_is_free_form():
    c = st.check("my_new_analysis", "anything", "raw text")
    assert (c.item_key, c.data, c.errors, c.warnings) == ("anything", "raw text", [], [])


def test_item_key_must_be_an_address():
    assert st.check("signature_matching", "main", {"known_function": "f"}).errors
    assert st.check("signature_matching", 0x10, {"known_function": "f"}).item_key == "0x10"


def test_boundary_end_and_size_complete_each_other():
    assert st.check("function_boundary", "0x1000", {"size": 0x20}).data["end"] == "0x1020"
    assert st.check("function_boundary", "0x1000", {"end": "0x1020"}).data["size"] == 0x20
    assert st.check("function_boundary", "0x1000", {"end": "0x1020", "size": 0x10}).errors
    assert st.check("function_boundary", "0x1000", {"end": "0xfff"}).errors
    assert st.check("function_boundary", "0x1000", {"name_hint": "f"}).errors


def test_bad_evidence_warns_but_bad_claim_errors():
    c = st.check("signature_matching", "0x10", {"known_function": "memcpy", "known_address": "FUN_1"})
    assert not c.errors and c.warnings and c.data["known_address"] == "FUN_1"
    c = st.check("signature_matching", "0x10", {"known_function": ""})
    assert c.errors == ["`known_function` is required"]


def test_null_fields_mean_absent():
    c = st.check("signature_matching", "0x10", {"known_function": "f", "library": None, "explanation": ""})
    assert c.data == {"known_function": "f"} and not c.warnings


def test_equation_needs_an_expression_or_explanation():
    assert st.check("equation_recovery", "0x10", {"r2": 0.9}).errors
    assert not st.check("equation_recovery", "0x10", {"explanation": "adds one"}).errors
    assert st.check("equation_recovery", "0x10", {"recovered_expression": 3}).data["recovered_expression"] == "3"


MODEL = {"kind": "piecewise", "inputs": [{"name": "x0", "type": "float32"}, {"name": "x1", "type": "float32"}],
         "outputs": [{"name": "y0", "type": "float32"}],
         "pieces": [{"guard": {"input_bounds": [[-1, 1], [-1, 1]]}, "expression": "x1 * x0"}]}


def test_equation_model_is_the_claim():
    data = {"model": MODEL, "recovered_expression": "y0 = x1 * x0",
            "programs": [{"language": "julia", "source": "f(x0, x1) = x1 * x0", "entry": "f", "fidelity": "exact"},
                         {"language": "modelica", "source": "function f ... end f;", "fidelity": "approximate"}],
            "validation": {"status": "validated"}}
    c = st.check("equation_recovery", "0x10", data)
    assert not c.errors and not c.warnings
    assert st.claim("equation_recovery", c.data) == {"model": MODEL}
    # Evidence (program, validation, rendering) never splits agreeing producers.
    other = dict(data, programs=[{"language": "julia", "source": "other"}], recovered_expression="x0*x1")
    assert st.hypothesis_id("equation_recovery", other, "0x10") == st.hypothesis_id("equation_recovery", data, "0x10")
    assert st.hypothesis_id("equation_recovery", {"model": dict(MODEL, kind="other")}, "0x10") != \
        st.hypothesis_id("equation_recovery", data, "0x10")


@pytest.mark.parametrize("model", [
    "x + 1", {"inputs": MODEL["inputs"], "outputs": MODEL["outputs"]},
    dict(MODEL, inputs=[]), dict(MODEL, outputs=[{"name": "y0", "type": "real"}]),
    dict(MODEL, inputs=[{"type": "float32"}]),
])
def test_malformed_models_are_rejected(model):
    assert st.check("equation_recovery", "0x10", {"model": model}).errors


def test_model_host_paths_and_bad_programs_are_flagged():
    c = st.check("equation_recovery", "0x10", {"model": dict(MODEL, library="/opt/tool/lib")})
    assert not c.errors and "host paths" in c.warnings[0]
    for bad in ({"source": "x"}, [{"source": "x"}], [{"language": "c", "source": "x", "fidelity": "close"}]):
        c = st.check("equation_recovery", "0x10", {"model": MODEL, "programs": bad})
        assert not c.errors and "`programs`" in c.warnings[0]     # bad evidence is kept, flagged


def test_cfg_requires_the_entry_block_and_block_addresses():
    assert st.check("cfg_generation", "0x10", {"nodes": [{"id": "0x20"}], "edges": []}).errors
    assert st.check("cfg_generation", "0x10", {"nodes": [{"id": "b1"}], "edges": []}).errors
    c = st.check("cfg_generation", "0x10", {"nodes": [{"id": 0x20}, {"id": "0x010"}],
                                            "edges": [{"source": 16, "target": "0x20", "type": "branch"}]})
    assert not c.errors and c.warnings                       # unknown edge type is evidence
    assert [n["id"] for n in c.data["nodes"]] == ["0x10", "0x20"]
    assert c.data["edges"][0]["source"] == "0x10"


def test_claim_ignores_evidence():
    a = {"known_function": "memcpy", "library": "libc", "explanation": "FID hash match"}
    b = {"known_function": "memcpy", "confidence": 0.7, "match_source": "diff"}
    assert st.hypothesis_id("signature_matching", a) == st.hypothesis_id("signature_matching", b)
    assert st.hypothesis_id("signature_matching", a) != \
        st.hypothesis_id("signature_matching", dict(a, known_function="memmove"))
    # A boundary's claim is its extent, not the tool's name for the function.
    assert st.hypothesis_id("function_boundary", {"end": "0x20", "name_hint": "main"}) == \
        st.hypothesis_id("function_boundary", {"end": "0x20", "name_hint": "fcn.00000010"})


def _graph(blocks, edges):
    return {"nodes": [{"id": b} for b in blocks],
            "edges": [{"source": s, "target": t} for s, t in edges]}


def test_cfg_claim_is_independent_of_block_splitting_conventions():
    # One tool ends a block at a call (0x10 -> 0x18 straight-line) and lists
    # unreachable padding (0x40); another does neither. Same control flow.
    split = _graph(["0x10", "0x18", "0x20", "0x30", "0x40"],
                   [("0x10", "0x18"), ("0x18", "0x20"), ("0x18", "0x30"), ("0x40", "0x30")])
    whole = _graph(["0x10", "0x20", "0x30"], [("0x10", "0x20"), ("0x10", "0x30")])
    assert st.claim("cfg_generation", split, "0x10") == st.claim("cfg_generation", whole, "0x10")
    assert st.hypothesis_id("cfg_generation", split, "0x10") == st.hypothesis_id("cfg_generation", whole, "0x10")
    # ...but different control flow is a different claim.
    other = _graph(["0x10", "0x20", "0x30"], [("0x10", "0x20"), ("0x20", "0x30")])
    assert st.claim("cfg_generation", other, "0x10") != st.claim("cfg_generation", whole, "0x10")


def test_cfg_claim_keeps_loops():
    loop = _graph(["0x10", "0x20", "0x30"], [("0x10", "0x20"), ("0x20", "0x30"), ("0x30", "0x20")])
    assert st.claim("cfg_generation", loop, "0x10") == {"nodes": ["0x10", "0x20"],
                                                        "edges": [["0x10", "0x20"], ["0x20", "0x20"]]}


# --------------------------------------------------------------------------- #
# Enforcement by the orchestrator
# --------------------------------------------------------------------------- #
SIG = "signature_matching"


def _worker(name, cat=SIG):
    w = Worker(name=name, category=cat, version="1.0")
    assert w.register() is True
    return w


def _state(r, cat, item, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        val = r.get(f"xbin:bb:{cat}:{item}")
        if val:
            return json.loads(val)
        time.sleep(0.05)
    return None


def test_nonconforming_result_is_rejected_with_the_reason(clean_redis, capsys):
    w = _worker("fmt_bad")
    assert w.post_result("main", {"name": "memcpy"}, 1.0) is False
    out = capsys.readouterr().out
    assert "must be the function's entry address" in out and "`known_function` is required" in out
    assert not clean_redis.keys(f"xbin:bb:{SIG}:*")


def test_spellings_of_one_address_land_on_one_item(clean_redis):
    assert _worker("fmt_a").post_result("0x00401000", {"known_function": "memcpy"}, 1.0) is True
    assert _worker("fmt_b").post_result(0x401000, {"known_function": "memcpy", "library": "libc"}, 1.0)
    st_ = _state(clean_redis, SIG, "0x401000")
    assert st_ and clean_redis.keys(f"xbin:bb:{SIG}:*") == ["xbin:bb:signature_matching:0x401000"]
    # Same claim, different evidence: one hypothesis with both tools as producers.
    assert len(st_["hypotheses"]) == 1
    assert st_["hypotheses"][0]["producers"] == ["fmt_a", "fmt_b"]
    # REST lookups accept any spelling too.
    resp = requests.get(f"http://localhost:8000/api/v1/blackboard/{SIG}/0x00401000")
    assert resp.status_code == 200 and resp.json()["hypotheses"][0]["data"]["known_function"] == "memcpy"


def test_agreeing_tools_are_not_a_conflict(clean_redis):
    # Two tools name the same function with near-equal scores: that is
    # agreement, not the CONFLICTED it used to be when their evidence differed.
    _worker("fid").post_result("0x500", {"known_function": "foo", "library": "a"}, 1.0)
    _worker("ghidriff").post_result("0x500", {"known_function": "foo", "explanation": "diff"}, 1.0)
    st_ = _state(clean_redis, SIG, "0x500")
    assert st_["status"] == "RESOLVED" and len(st_["hypotheses"]) == 1


def test_warnings_are_recorded_on_the_hypothesis(clean_redis):
    _worker("fmt_w").post_result("0x600", {"known_function": "f", "known_address": "FUN_1"}, 1.0)
    hyp = _state(clean_redis, SIG, "0x600")["hypotheses"][0]
    assert hyp["schema_warnings"] and "known_address" in hyp["schema_warnings"][0]


def test_standards_endpoint(clean_redis):
    body = requests.get("http://localhost:8000/api/v1/standards").json()
    assert body["format_version"] == st.FORMAT_VERSION
    assert body["categories"]["function_boundary"]["fields"]["end"]["type"] == "address"


class _Req:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_warn_mode_accepts_and_flags(clean_redis, monkeypatch):
    from xbin_orchestrator import main as orch
    monkeypatch.setattr(orch, "SCHEMA_MODE", "warn")
    monkeypatch.setattr(orch, "r", clean_redis)
    resp = orch.XbinOrchestratorServicer().PostResult(_Req(
        analysis_type=SIG, item_key="0x700", result_data=json.dumps({"name": "x"}),
        confidence=1.0, backend_name="legacy_tool"), None)
    assert resp.accepted
    hyp = _state(clean_redis, SIG, "0x700")["hypotheses"][0]
    assert hyp["schema_errors"] == ["`known_function` is required"]


def test_cfg_view_credits_every_producer(clean_redis):
    # Two tools see the same control flow, one splitting a block at a call:
    # one hypothesis, and the graph view shows both tools vouching for it.
    split = _graph(["0x10", "0x18", "0x20"], [("0x10", "0x18"), ("0x18", "0x20")])
    whole = _graph(["0x10", "0x20"], [("0x10", "0x20")])
    whole["edges"][0]["type"] = "jump"
    assert _worker("cfg_a", "cfg_generation").post_result("0x10", split, 0.9)
    assert _worker("cfg_b", "cfg_generation").post_result("0x10", whole, 0.9)
    st_ = _state(clean_redis, "cfg_generation", "0x10")
    assert len(st_["hypotheses"]) == 1 and st_["hypotheses"][0]["producers"] == ["cfg_a", "cfg_b"]
    view = requests.get("http://localhost:8000/api/v1/blackboard/cfg_generation/0x10/consensus").json()
    assert {v["backend"] for v in view["nodes"]["0x10"]["vouches"]} == {"cfg_a", "cfg_b"}

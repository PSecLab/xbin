"""The function_boundary ranker scores by PASS stamps that actually exist.

Stamps live on the item (`verifications`, keyed by `target_id`), not on the
hypotheses carried in a BLACKBOARD_UPDATE event. The ranker used to read them
off the event's top hypothesis, always counted zero, and so overwrote the top
hypothesis's weighted score with its bare raw confidence.

Drives the real plugin class against the live orchestrator (gRPC + REST).
"""
import importlib.util
import json
import os

from xbin.sdk import Worker

CAT = "function_boundary"
_RANKER = os.path.join(os.path.dirname(__file__), "..", "plugins", CAT,
                       "boundary_ranker", "boundary_ranker.py")


def _load_ranker():
    spec = importlib.util.spec_from_file_location("boundary_ranker_under_test", _RANKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)   # @xbin.plugin makes it the SDK's current worker
    return mod.BoundaryRanker()


def _state(r, item):
    return json.loads(r.get(f"xbin:bb:{CAT}:{item}"))


def _producer(name):
    w = Worker(name=name, category=CAT, version="1.0")
    assert w.register() is True
    return w


def test_ranker_promotes_verified_hypothesis(clean_redis):
    r = clean_redis
    item = "0x401000"
    _producer("radare_boundaries").post_result(item, {"start": "0x401000", "size": 40}, 1.0)  # 0.85
    _producer("angr_boundaries").post_result(item, {"start": "0x401000", "size": 64}, 1.0)    # 0.90
    st = _state(r, item)
    angr = next(h for h in st["hypotheses"] if h["backend"] == "angr_boundaries")
    radare = next(h for h in st["hypotheses"] if h["backend"] == "radare_boundaries")
    assert st["hypotheses"][0]["id"] == angr["id"]

    ranker = _load_ranker()

    # No stamps yet: the ranker must not touch the producers' weighted scores.
    ranker.on_update(CAT, item, angr, st["hypotheses"][0])
    st = _state(r, item)
    assert {h["id"]: h["score"] for h in st["hypotheses"]} == {angr["id"]: 0.9, radare["id"]: 0.85}

    # Two independent PASS stamps on the lower-ranked hypothesis.
    for name in ("verifier_a", "verifier_b"):
        v = Worker(name=name, category=CAT, version="1.0", is_validator=True)
        assert v.register() is True
        assert v.submit_verification(target_id=radare["id"], verdict="PASS", item_key=item) is True

    # A verifier stamping the same hypothesis again (e.g. when another producer
    # joins it) is still one verifier.
    assert v.submit_verification(target_id=radare["id"], verdict="PASS", item_key=item) is True

    ranker.on_update(CAT, item, None, st["hypotheses"][0])   # verification-triggered event
    st = _state(r, item)
    assert st["hypotheses"][0]["id"] == radare["id"]
    assert st["hypotheses"][0]["score"] == 2.85               # 0.85 weighted (radare) + 2 * 0.5 + 1.0 consensus bonus
    assert st["hypotheses"][1]["score"] == 0.9                # unverified score left alone

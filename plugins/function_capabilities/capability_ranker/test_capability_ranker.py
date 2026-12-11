"""The capability_ranker's decisions through its ``on_update``, with a stand-in ``xbin``:

    pytest plugins/function_capabilities/capability_ranker
"""
import importlib.util
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "_bases", "verification"))


class FakeBoard(types.SimpleNamespace):
    def __init__(self, item):
        super().__init__(item=item, updates=[])

    @staticmethod
    def plugin(**_):
        return lambda cls: cls

    def get_analysis(self, category, item_key=None):
        return self.item

    def update_rank(self, item_key, target_id, new_score, **guards):
        self.updates.append((target_id, new_score, guards))
        return True


def _stamp(hid, verdict, effect, conditional=False):
    receipt = {"schema_version": 1, "check_id": "capabilities.api", "check_version": "1", "scope": {"kind": "subclaim"},
               "property": "p", "method": "metadata_exact", "effect": effect, "summary": effect,
               "reason_code": "TEST", "conditional": conditional, "assumptions": []}
    return {"target_id": hid, "verdict": verdict, "receipt": receipt, "binary_id": "b1", "context_id": "c1"}


def run(stamps):
    board = FakeBoard({"binary_id": "b1", "context_id": "c1", "revision": 3, "verifications": stamps,
                       "hypotheses": [{"id": "A", "base_score": 0.9, "score": 0.9},
                                      {"id": "B", "base_score": 0.6, "score": 0.6}]})
    sys.modules["xbin"] = board
    spec = importlib.util.spec_from_file_location("capability_ranker_under_test", os.path.join(HERE, "capability_ranker.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.CapabilityRanker().on_update("function_capabilities", "k", None, None)
    return {hid: s for hid, s, _ in board.updates}, board.updates


def test_contradiction_sinks_and_support_is_bounded():
    scores, updates = run([_stamp("A", "FAIL", "contradiction"), _stamp("B", "PASS", "support")])
    assert scores["A"] < 0 < scores["B"] <= 0.6 + 0.25
    assert all(g["binary_id"] == "b1" and g["expected_revision"] == 3 for _, _, g in updates)


def test_conditional_contradiction_moves_nothing():
    scores, _ = run([_stamp("A", "FAIL", "contradiction", conditional=True)])
    assert not scores or scores.get("A", 0.9) == 0.9

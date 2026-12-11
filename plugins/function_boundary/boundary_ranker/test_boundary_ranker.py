"""The boundary ranker's decisions, driven through its ``on_update`` with a
stand-in ``xbin`` that serves an item and records rank updates (the
orchestrator's own guards are covered by tests/test_verification_protocol.py):

    pytest plugins/function_boundary/boundary_ranker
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
        for h in self.item["hypotheses"]:
            if h["id"] == target_id:
                h["score"], h["rank_basis"] = new_score, guards.get("basis")
        return True


def _ranker(board):
    sys.modules["xbin"] = board
    spec = importlib.util.spec_from_file_location("boundary_ranker_under_test", os.path.join(HERE, "boundary_ranker.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.BoundaryRanker()


def _stamp(hid, verdict, effect, check="boundary.extent", prop="end", kind="claim", **extra):
    receipt = dict({"schema_version": 1, "check_id": check, "check_version": "1", "scope": {"kind": kind},
                    "property": prop, "method": "abstract_interpretation", "effect": effect, "summary": f"{effect}",
                    "reason_code": "TEST", "assumptions": ["x86-64 System V"]}, **extra)
    return {"target_id": hid, "verdict": verdict, "receipt": receipt, "binary_id": "b1", "context_id": "c1",
            "verifier_name": "boundary_validator"}


def _item(stamps):
    return {"binary_id": "b1", "context_id": "c1", "revision": 7, "verifications": stamps,
            "hypotheses": [{"id": "A", "base_score": 0.9, "score": 0.9}, {"id": "B", "base_score": 0.7, "score": 0.7}]}


def test_contradiction_sinks_the_preferred_candidate_once():
    board = FakeBoard(_item([_stamp("A", "FAIL", "contradiction"), _stamp("B", "PASS", "support")]))
    ranker = _ranker(board)
    ranker.on_update("function_boundary", "0x401000", None, None)
    scores = {hid: s for hid, s, _ in board.updates}
    assert scores["A"] < 0 < scores["B"]
    assert scores == {"A": round(-1 + 0.25 * 0.9, 3), "B": round(0.7 + 0.25, 3)}
    guards = board.updates[0][2]
    assert (guards["binary_id"], guards["context_id"], guards["expected_revision"]) == ("b1", "c1", 7)
    assert guards["basis"]["contradicted_by"] or guards["basis"]["supported_by"]
    board.updates.clear()
    ranker.on_update("function_boundary", "0x401000", None, None)   # the same evidence again
    assert board.updates == []


def test_stale_conditional_payload_and_unlisted_checks_do_not_count():
    stamps = [_stamp("A", "FAIL", "contradiction", check="boundary.entry", prop="ordinary-call entry",
                     conditional=True),
              _stamp("A", "FAIL", "contradiction", kind="payload"),
              dict(_stamp("A", "FAIL", "contradiction"), stale=True),
              dict(_stamp("A", "FAIL", "contradiction"), binary_id="other"),
              _stamp("A", "FAIL", "contradiction", check="someone.else")]
    board = FakeBoard(_item(stamps))
    _ranker(board).on_update("function_boundary", "0x401000", None, None)
    assert board.updates == []


def test_conflicting_receipts_are_kept_out_of_the_score():
    board = FakeBoard(_item([_stamp("A", "FAIL", "contradiction"), _stamp("A", "PASS", "support"),
                             _stamp("B", "PASS", "support", check="boundary.entry", prop="ordinary-call entry")]))
    _ranker(board).on_update("function_boundary", "0x401000", None, None)
    basis = {hid: g["basis"] for hid, _, g in board.updates}
    assert basis["A"]["conflicts"] == [{"check_id": "boundary.extent", "property": "end"}]
    assert {hid: s for hid, s, _ in board.updates}["A"] == 0.9         # not sunk by a conflicted fact


def test_all_contradicted_keeps_order_and_says_so():
    board = FakeBoard(_item([_stamp("A", "FAIL", "contradiction"), _stamp("B", "FAIL", "contradiction")]))
    _ranker(board).on_update("function_boundary", "0x401000", None, None)
    scores = {hid: s for hid, s, _ in board.updates}
    assert scores["A"] > scores["B"] and max(scores.values()) < 0
    assert board.updates[0][2]["basis"]["item"]["all_contradicted"] is True

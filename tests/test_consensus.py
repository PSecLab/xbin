"""Consensus-engine coverage for the BINDonly blackboard.

Drives the real gRPC + Redis path via the SDK `Worker` with synthetic
hypotheses that use the REAL backend names, so the asserted scores exercise
`BACKEND_WEIGHTS` and the CONFLICTED/RESOLVED / dedup-vouch / ranker-override
logic in src/xbin_orchestrator/main.py. No Docker, no ollama.

Weights (main.py BACKEND_WEIGHTS): fid=1.0, ghidriff=0.95, bind_se=0.85,
symbolic_regression=0.85, bind_arbiter=1.0, unknown=0.5. MARGIN_THRESHOLD=0.05.
"""
import json
import threading
import time

from xbin.sdk import Worker

SIG = "signature_matching"
EQ = "equation_recovery"


def _state(r, cat, item, timeout=3.0):
    key = f"xbin:bb:{cat}:{item}"
    start = time.time()
    while time.time() - start < timeout:
        val = r.get(key)
        if val:
            return json.loads(val)
        time.sleep(0.05)
    return None


def _post(name, cat, item, data, conf, is_validator=False, is_ranker=False):
    w = Worker(name=name, category=cat, version="1.0",
               is_validator=is_validator, is_ranker=is_ranker)
    assert w.register() is True
    return w


def test_backend_weights(clean_redis):
    r = clean_redis
    _post("fid", SIG, None, None, None).post_result("0x100", {"known_function": "memcpy"}, 1.0)
    _post("bind_se", SIG, None, None, None).post_result("0x200", {"known_function": "memcpy"}, 1.0)
    _post("radare2", SIG, None, None, None).post_result("0x300", {"known_function": "memcpy"}, 1.0)  # unknown backend

    assert _state(r, SIG, "0x100")["hypotheses"][0]["score"] == 1.0    # fid 1.0
    assert _state(r, SIG, "0x200")["hypotheses"][0]["score"] == 0.85   # bind_se 0.85
    assert _state(r, SIG, "0x300")["hypotheses"][0]["score"] == 0.5    # unknown fallback


def test_resolved_single_source(clean_redis):
    r = clean_redis
    _post("fid", SIG, None, None, None).post_result("0x1000", {"known_function": "foo"}, 1.0)
    st = _state(r, SIG, "0x1000")
    assert st["status"] == "RESOLVED"
    assert len(st["hypotheses"]) == 1


def test_conflicted_within_margin(clean_redis):
    r = clean_redis
    item = "0x2000"
    # gap 0.03 is comfortably <= MARGIN_THRESHOLD (0.05). (A gap of exactly 0.05
    # is a float-representation boundary and deliberately avoided here.)
    _post("fid", SIG, None, None, None).post_result(item, {"known_function": "foo"}, 0.98)       # 0.98
    _post("ghidriff", SIG, None, None, None).post_result(item, {"known_function": "bar"}, 1.0)   # 0.95
    st = _state(r, SIG, item)
    assert st["status"] == "CONFLICTED"
    assert len(st["hypotheses"]) == 2
    assert st["hypotheses"][0]["backend"] == "fid"      # 0.98 > 0.95 -> fid on top


def test_resolved_outside_margin(clean_redis):
    r = clean_redis
    item = "0x3000"
    _post("fid", SIG, None, None, None).post_result(item, {"known_function": "foo"}, 1.0)       # 1.0
    _post("bind_se", SIG, None, None, None).post_result(item, {"known_function": "bar"}, 0.5)   # 0.425, gap 0.575
    st = _state(r, SIG, item)
    assert st["status"] == "RESOLVED"


def test_agreement_raises_the_score(clean_redis):
    # Two tools making the same claim are independent evidence for it:
    # 1 - (1 - 0.6)(1 - 0.76) = 0.904, above either alone.
    r = clean_redis
    item = "0x4100"
    _post("fid", SIG, None, None, None).post_result(item, {"known_function": "crc32"}, 0.6)            # 0.6
    _post("ghidriff", SIG, None, None, None).post_result(item, {"known_function": "crc32"}, 0.8)       # 0.76
    top = _state(r, SIG, item)["hypotheses"][0]
    assert top["support"] == {"fid": 0.6, "ghidriff": 0.76}
    assert top["score"] == 0.904
    # A rival claim by one tool now loses to the corroborated one.
    _post("bind_se", SIG, None, None, None).post_result(item, {"known_function": "crc16"}, 1.0)        # 0.85
    st = _state(r, SIG, item)
    assert st["hypotheses"][0]["data"]["known_function"] == "crc32" and st["status"] == "RESOLVED"


def test_a_ranked_score_is_not_rescored_by_agreement(clean_redis):
    r = clean_redis
    item = "0x4200"
    _post("fid", SIG, None, None, None).post_result(item, {"known_function": "crc32"}, 0.6)
    hyp_id = _state(r, SIG, item)["hypotheses"][0]["id"]
    _post("bind_arbiter", SIG, None, None, None, is_ranker=True).update_rank(item_key=item, target_id=hyp_id, new_score=0.3)
    _post("ghidriff", SIG, None, None, None).post_result(item, {"known_function": "crc32"}, 1.0)
    top = _state(r, SIG, item)["hypotheses"][0]
    assert top["score"] == 0.3 and top["ranked"] == "bind_arbiter" and "ghidriff" in top["producers"]


def test_producer_dedup(clean_redis):
    r = clean_redis
    item = "0x4000"
    data = {"known_function": "crc32"}
    _post("fid", SIG, None, None, None).post_result(item, data, 1.0)       # score 1.0
    _post("ghidriff", SIG, None, None, None).post_result(item, dict(data), 1.0)  # identical -> deduplicated
    st = _state(r, SIG, item)
    assert len(st["hypotheses"]) == 1                                   # deduped
    top = st["hypotheses"][0]
    assert top["backend"] == "fid"                                      # original author kept
    assert "ghidriff" in top.get("producers", [])
    assert top["score"] == 1.0                                          # already 1.0: agreement never raises it past 1


def test_self_dedup_ignored(clean_redis):
    r = clean_redis
    item = "0x5000"
    data = {"known_function": "crc32"}
    w = _post("fid", SIG, None, None, None)
    w.post_result(item, data, 1.0)
    w.post_result(item, dict(data), 1.0)   # same backend, identical data
    st = _state(r, SIG, item)
    assert len(st["hypotheses"]) == 1
    assert st["hypotheses"][0].get("producers", []) == ["fid"]
    assert st["hypotheses"][0]["score"] == 1.0


def test_verifier_stamp_does_not_change_score(clean_redis):
    r = clean_redis
    item = "0x6000"
    _post("fid", SIG, None, None, None).post_result(item, {"known_function": "foo"}, 1.0)  # 1.0
    verifier = _post("cross_checker", SIG, None, None, None, is_validator=True)
    st = _state(r, SIG, item)
    target_id = st["hypotheses"][0]["id"]
    verifier.submit_verification(target_id=target_id, verdict="PASS", confidence=1.0, evidence="Verified", item_key=item)
    updated_state = _state(r, SIG, item)
    assert updated_state is not None
    top = updated_state["hypotheses"][0]
    assert len(updated_state.get("verifications", [])) == 1
    assert updated_state["verifications"][0]["verifier_name"] == "cross_checker"
    assert updated_state["verifications"][0]["verdict"] == "PASS"
    assert top["score"] == 1.0   # score remains unchanged


def test_ranker_override(clean_redis):
    r = clean_redis
    item = "0x7000"
    _post("fid", SIG, None, None, None).post_result(item, {"known_function": "foo"}, 0.98)       # 0.98
    _post("ghidriff", SIG, None, None, None).post_result(item, {"known_function": "bar"}, 1.0)   # 0.95 -> CONFLICTED
    st = _state(r, SIG, item)
    assert st["status"] == "CONFLICTED"
    ghidriff_id = next(h["id"] for h in st["hypotheses"] if h["backend"] == "ghidriff")

    ranker = _post("bind_arbiter", SIG, None, None, None, is_ranker=True)
    ranker.update_rank(item_key=item, target_id=ghidriff_id, new_score=2.0)  # arbiter _SCORE_CONSENSUS
    st = _state(r, SIG, item)
    assert st is not None
    assert st["hypotheses"][0]["backend"] == "ghidriff"   # boosted to the top
    assert st["hypotheses"][0]["score"] == 2.0
    assert st["status"] == "RESOLVED"                     # gap 1.05 > margin


def test_two_categories_isolated(clean_redis):
    r = clean_redis
    item = "0x8000"
    w = _post("bind_se", EQ, None, None, None)
    w.post_result(item, {"known_function": "sqrtf"}, 1.0, category=SIG)                 # identity cross-post
    w.post_result(item, {"recovered_expression": "x*x"}, 1.0, category=EQ)             # semantic
    sig = _state(r, SIG, item)
    eq = _state(r, EQ, item)
    assert sig is not None and eq is not None
    assert len(sig["hypotheses"]) == 1 and len(eq["hypotheses"]) == 1
    assert sig["hypotheses"][0]["data"].get("known_function") == "sqrtf"
    assert eq["hypotheses"][0]["data"].get("recovered_expression") == "x*x"


def test_concurrent_posts_to_one_item_are_not_lost(clean_redis):
    """Writes to one item are a read-modify-write of a single JSON blob on a
    threaded gRPC server. Unserialized, simultaneous posts each read the old
    state and the last write drops the others' hypotheses."""
    from concurrent.futures import ThreadPoolExecutor

    r = clean_redis
    item = "0x9000"
    n = 24
    workers = [_post(f"racer_{i}", SIG, None, None, None) for i in range(n)]
    barrier = threading.Barrier(n)

    def post(i):
        barrier.wait()
        workers[i].post_result(item, {"known_function": f"f{i}"}, 0.5 + i / 100)

    with ThreadPoolExecutor(max_workers=n) as pool:
        list(pool.map(post, range(n)))

    st = _state(r, SIG, item)
    assert st is not None
    assert len(st["hypotheses"]) == n, f"lost {n - len(st['hypotheses'])} of {n} concurrent posts"
    scores = [h["score"] for h in st["hypotheses"]]
    assert scores == sorted(scores, reverse=True)

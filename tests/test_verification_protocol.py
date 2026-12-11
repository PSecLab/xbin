"""Verification is bound to what it checked (docs/verification.md).

Regressions for the concrete risks of asynchronous verification: a late
stamp or rank attaching to an item that now describes another binary, echoes
counted as votes, one producer's payload certified on behalf of another's, a
preflight PASS hiding a contradiction, a check outliving the fact it relied
on, a crashing checker taking other results down, and verification progress
confused with producer completion.

Real orchestrator and SDK; producers and verifiers are in-test workers with
made-up names. Categories are the standard ones (their item keys are
addresses), never a tool.
"""
import json
import os
import struct
import threading
import time
import uuid

import requests

import libxbin
from xbin.sdk import Worker
from xbin_orchestrator import evidence, planner

REST = "http://localhost:8000"
UPLOADS = os.path.join(os.path.dirname(__file__), "..", "uploads")
X86_64_ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HH", 2, 62) + bytes(64)
CAT = "function_boundary"


def _upload(requested="none_such_analysis"):
    name = f"vp_{uuid.uuid4().hex[:8]}.bin"
    try:
        resp = requests.post(f"{REST}/api/v1/upload", files={"file": (name, X86_64_ELF + uuid.uuid4().bytes)},
                             data={"requested_analyses": requested}, timeout=30)
    finally:
        path = os.path.join(UPLOADS, name)
        if os.path.exists(path):
            os.remove(path)
    resp.raise_for_status()
    return resp.json()["binary_id"]


def _binary(binary_id):
    return next(b for b in requests.get(f"{REST}/api/v1/binaries").json()["binaries"] if b["id"] == binary_id)


def _worker(name, binary_id=None, **roles):
    w = Worker(name=name, category=roles.pop("category", CAT), version="1.0", **roles)
    assert w.register() is True
    w.binary_id = binary_id or ""
    if binary_id:
        w.context_id = _binary(binary_id)["context_id"]
    return w


def _state(r, item, cat=CAT):
    raw = r.get(f"xbin:bb:{cat}:{item}")
    return json.loads(raw) if raw else None


def _receipt(check="frame_return_origin", prop="return_origin_is_entry_return_address", effect="contradiction",
             kind="claim", **extra):
    return dict({"schema_version": 1, "check_id": check, "check_version": "1", "scope": {"kind": kind},
                 "property": prop, "method": "static", "effect": effect,
                 "summary": "test receipt", "reason_code": "TEST", "witness": {"pc": "0x10"}}, **extra)


def _stamp(v, item, hyp, verdict, receipt, cat=CAT, **ids):
    return v._submit(target_id=hyp, verdict=verdict, evidence=receipt, item_key=item, category=cat, **ids)


def _view_answer(binary_id, item, cat=CAT):
    view = requests.get(f"{REST}/api/v1/functions", params={"binary_id": binary_id}).json()
    fn = next(f for f in view["functions"] if f["address"] == item)
    return fn["findings"][cat]


# --------------------------------------------------------------- identity --

def test_late_stamp_for_another_binary_is_rejected(clean_redis):
    a, b = _upload(), _upload()
    item = "0x401000"
    _worker("tool_a", a).post_result(item, {"start": item, "end": "0x401020"}, 1.0)
    hyp = _state(clean_redis, item)["hypotheses"][0]["id"]
    # the same address and claim, now about binary b: the item is replaced
    _worker("tool_a", b).post_result(item, {"start": item, "end": "0x401020"}, 1.0)
    st = _state(clean_redis, item)
    assert st["binary_id"] == b and st["hypotheses"][0]["id"] == hyp   # same claim id, other binary

    v = _worker("check_alpha", is_validator=True)
    late = _stamp(v, item, hyp, "FAIL", _receipt(), binary_id=a, context_id=_binary(a)["context_id"])
    assert late.accepted is False and late.stale is True
    other_context = _stamp(v, item, hyp, "FAIL", _receipt(), binary_id=b, context_id="not-this-context")
    assert other_context.accepted is False and other_context.stale is True
    assert _state(clean_redis, item)["verifications"] == []
    ok = _stamp(v, item, hyp, "FAIL", _receipt(), binary_id=b, context_id=_binary(b)["context_id"])
    assert ok.accepted is True and not ok.stale


def test_late_result_about_an_earlier_upload_cannot_undo_a_later_one(clean_redis):
    a, b = _upload(), _upload()
    item = "0x402000"
    assert _worker("tool_a", b).post_result(item, {"start": item, "end": "0x402040"}, 1.0) is True
    assert _worker("tool_b", a).post_result(item, {"start": item, "end": "0x402010"}, 1.0) is False
    st = _state(clean_redis, item)
    assert st["binary_id"] == b and [h["data"]["end"] for h in st["hypotheses"]] == ["0x402040"]


def test_rank_computed_on_an_old_revision_is_rejected(clean_redis):
    b = _upload()
    item = "0x403000"
    p = _worker("tool_a", b)
    p.post_result(item, {"start": item, "end": "0x403020"}, 1.0)
    st = _state(clean_redis, item)
    hyp, rev = st["hypotheses"][0]["id"], st["revision"]
    ranker = _worker("rank_alpha", is_ranker=True)
    _worker("tool_b", b).post_result(item, {"start": item, "end": "0x403040"}, 1.0)   # revision moves on
    assert ranker.update_rank(item, hyp, 5.0, binary_id=b, expected_revision=rev) is False
    assert ranker.update_rank(item, hyp, 5.0, binary_id="f" * 64) is False
    assert all(h["score"] < 5 for h in _state(clean_redis, item)["hypotheses"])
    now = _state(clean_redis, item)["revision"]
    assert ranker.update_rank(item, hyp, 5.0, binary_id=b, expected_revision=now) is True
    # a rank does not move the revision: a ranker may set several scores from one reading
    assert _state(clean_redis, item)["revision"] == now


def test_malformed_receipt_is_rejected_and_legacy_text_is_not_counted(clean_redis):
    b = _upload()
    item = "0x404000"
    _worker("tool_a", b).post_result(item, {"start": item, "end": "0x404020"}, 1.0)
    hyp = _state(clean_redis, item)["hypotheses"][0]["id"]
    v = _worker("check_alpha", b, is_validator=True)
    bad = _stamp(v, item, hyp, "FAIL", {"schema_version": 1, "check_id": "x"})
    assert bad.accepted is False and "receipt" in bad.error_message
    assert v.submit_verification(hyp, "FAIL", evidence="looked wrong", item_key=item) is True
    answer = _view_answer(b, item)["best"]
    assert answer["rejected_by"] == ["check_alpha"]                  # compatibility list
    assert answer["verification"]["state"] == "legacy"               # ...but no current evidence
    assert answer["verification"]["contradicted"] == []


# -------------------------------------------------------------- dedup --

def test_an_echoed_check_is_one_stamp_and_a_changed_answer_is_an_inconsistency(clean_redis):
    b = _upload()
    item = "0x405000"
    _worker("tool_a", b).post_result(item, {"start": item, "end": "0x405020"}, 1.0)
    hyp = _state(clean_redis, item)["hypotheses"][0]["id"]
    v = _worker("check_alpha", b, is_validator=True)
    first = _stamp(v, item, hyp, "FAIL", _receipt())
    again = _stamp(v, item, hyp, "FAIL", _receipt())
    assert first.accepted and not first.duplicate
    assert again.accepted and again.duplicate
    assert len(_state(clean_redis, item)["verifications"]) == 1
    # another verifier running the same check is a different identity
    assert not _stamp(_worker("check_beta", b, is_validator=True), item, hyp, "FAIL", _receipt()).duplicate
    # the same check returning the other verdict: kept, flagged, counted by neither side
    flip = _stamp(v, item, hyp, "PASS", _receipt(effect="support"))
    assert flip.accepted and not flip.duplicate
    stamps = [s for s in _state(clean_redis, item)["verifications"] if s["verifier_name"] == "check_alpha"]
    assert len(stamps) == 2 and all(s.get("inconsistent") for s in stamps)
    v_ = _view_answer(b, item)["best"]["verification"]
    assert v_["contradicted"] == [evidence.parse_receipt(_receipt())[0]["property"]]   # check_beta's
    assert v_["supported"] == []


# ------------------------------------------------- candidates and payloads --

def test_a_non_top_candidate_is_checked_and_the_ranker_can_prefer_it(clean_redis):
    b = _upload()
    item = "0x406000"
    _worker("tool_a", b).post_result(item, {"start": item, "end": "0x406080"}, 1.0)
    _worker("tool_b", b).post_result(item, {"start": item, "end": "0x406040"}, 0.5)
    st = _state(clean_redis, item)
    top, alt = st["hypotheses"][0], st["hypotheses"][1]
    v = _worker("check_alpha", b, is_validator=True)
    assert _stamp(v, item, top["id"], "FAIL", _receipt()).accepted
    assert _stamp(v, item, alt["id"], "PASS", _receipt(effect="support")).accepted
    ranker = _worker("rank_alpha", b, is_ranker=True)
    rev = _state(clean_redis, item)["revision"]
    assert ranker.update_rank(item, top["id"], -1 + 0.25 * top["base_score"], binary_id=b, expected_revision=rev,
                              basis={"contradicted": True})
    finding = _view_answer(b, item)
    assert finding["best"]["id"] == alt["id"]
    assert finding["alternatives"][0]["verification"]["contradicted"]
    assert finding["alternatives"][0]["rank_basis"] == {"contradicted": True}
    assert finding["alternatives"][0]["base_score"] == top["base_score"]   # the producers' own score is kept


def test_a_check_of_one_payload_does_not_certify_another(clean_redis):
    b = _upload()
    item = "0x407000"
    _worker("tool_a", b).post_result(item, {"start": item, "end": "0x407020", "name_hint": "f"}, 1.0)
    _worker("tool_b", b).post_result(item, {"start": item, "end": "0x407020", "name_hint": "sub_407000"}, 1.0)
    hyp = _state(clean_redis, item)["hypotheses"][0]
    assert len(hyp["payloads"]) == 2 and len(hyp["producers"]) == 2      # one claim, two payloads
    mine = hyp["producer_payload"]["tool_a"]
    v = _worker("check_alpha", b, is_validator=True)
    r = _stamp(v, item, hyp["id"], "FAIL", _receipt(check="name_hint", prop="name_hint_matches_symbol",
                                                    kind="field"), payload_digest=mine)
    assert r.accepted
    gone = _stamp(v, item, hyp["id"], "PASS", _receipt(effect="support"), payload_digest="0" * 24)
    assert gone.accepted is False and gone.stale
    ver = _view_answer(b, item)["best"]["verification"]
    assert ver["contradicted"] == []                                    # the shared claim is untouched
    assert ver["payload_failures"] == ["name_hint_matches_symbol"]
    assert ver["checks"][0]["payload"] == mine


def test_a_revised_payload_is_kept_under_a_new_digest_and_announced(clean_redis):
    b = _upload()
    item = "0x408000"
    p = _worker("tool_a", b)
    events = []
    sub = clean_redis.pubsub()
    sub.subscribe("xbin:events")
    sub.get_message(timeout=1)
    p.post_result(item, {"start": item, "end": "0x408020", "name_hint": "v1"}, 1.0)
    p.post_result(item, {"start": item, "end": "0x408020", "name_hint": "v2"}, 1.0)
    p.post_result(item, {"start": item, "end": "0x408020", "name_hint": "v2"}, 1.0)   # an echo
    end = time.time() + 2
    while time.time() < end and len(events) < 3:
        m = sub.get_message(timeout=0.2)
        if m and m["type"] == "message":
            e = json.loads(m["data"])
            if e.get("item_key") == item:
                events.append(e)
    hyp = _state(clean_redis, item)["hypotheses"][0]
    assert len(hyp["payloads"]) == 2
    new = hyp["producer_payload"]["tool_a"]
    assert hyp["payloads"][new]["data"]["name_hint"] == "v2"
    assert [e["payload_changed"] for e in events] == [True, True, False]
    assert hyp["selected_payload"] != new            # the view keeps serving the first until a ranker selects


def test_decompilations_differing_inside_a_literal_stay_apart(clean_redis):
    b = _upload()
    item = "0x409000"
    _worker("tool_a", b, category="decompilation").post_result(item, {"source": 'return "a  b";'}, 1.0)
    _worker("tool_b", b, category="decompilation").post_result(item, {"source": 'return "a b";'}, 1.0)
    st = _state(clean_redis, item, "decompilation")
    assert len(st["hypotheses"]) == 2 and st["status"] == "RESOLVED"       # renderings: never a conflict


# -------------------------------------------------------- ranking inputs --

def test_a_preflight_pass_does_not_hide_a_contradiction():
    hyp = {"id": "h1", "producers": ["tool_a"]}
    stamps = [
        {"target_id": "h1", "verdict": "PASS", "binary_id": "b", "legacy": False,
         "receipt": evidence.parse_receipt(_receipt(check="decodes", prop="bytes_decode", effect="support")
                                           | {"method": "preflight"})[0]},
        {"target_id": "h1", "verdict": "FAIL", "binary_id": "b", "legacy": False, "stamp_id": "s2",
         "receipt": evidence.parse_receipt(_receipt())[0]},
    ]
    plan = {"categories": {CAT: "requested"}, "steps": {f"{CAT}/tool_a": {
        "name": "tool_a", "category": CAT, "role": "producer", "state": "done"}}}
    work = planner.needs_work(plan, {CAT: {"0x10": {"status": "RESOLVED", "hypotheses": [hyp],
                                                    "verifications": stamps}}})
    assert work and "failed_verification" in work[0]["reasons"]
    assert work[0]["failing_checks"][0]["witness"] == {"pc": "0x10"}
    v = evidence.verification(hyp, stamps)
    assert v["supported"] == [] and v["contradicted"] == ["return_origin_is_entry_return_address"]


def test_a_conditional_or_payload_failure_is_not_a_claim_contradiction():
    hyp = {"id": "h1"}
    cond = {"target_id": "h1", "verdict": "FAIL", "binary_id": "b",
            "receipt": evidence.parse_receipt(_receipt(conditional=True))[0]}
    field = {"target_id": "h1", "verdict": "FAIL", "binary_id": "b",
             "receipt": evidence.parse_receipt(_receipt(kind="payload"))[0]}
    assert not evidence.contradicts_claim(cond) and not evidence.contradicts_claim(field)


def test_every_candidate_contradicted_stays_visible(clean_redis):
    b = _upload()
    item = "0x40a000"
    _worker("tool_a", b).post_result(item, {"start": item, "end": "0x40a080"}, 1.0)
    _worker("tool_b", b).post_result(item, {"start": item, "end": "0x40a040"}, 0.5)
    v = _worker("check_alpha", b, is_validator=True)
    for h in _state(clean_redis, item)["hypotheses"]:
        assert _stamp(v, item, h["id"], "FAIL", _receipt()).accepted
    finding = _view_answer(b, item)
    assert finding["checks"]["all_contradicted"] is True
    view = libxbin.XbinClient(url=REST).functions(b)
    assert view[item].findings[CAT].all_contradicted
    assert view[item].findings[CAT].best.verification.refuted


# ------------------------------------------------------------ freshness --

def test_a_changed_dependency_makes_only_its_dependent_check_stale(clean_redis):
    b = _upload()
    fn = "0x40b000"
    _worker("tool_a", b).post_result(fn, {"start": fn, "end": "0x40b020"}, 0.5)
    boundary = _state(clean_redis, fn)["hypotheses"][0]
    _worker("tool_p", b, category="function_prototype").post_result(
        fn, {"return_type": "int", "parameters": [{"type": "int"}]}, 1.0)
    proto = _state(clean_redis, fn, "function_prototype")["hypotheses"][0]["id"]
    v = _worker("check_alpha", b, is_validator=True, category="function_prototype")
    dep = [{"category": CAT, "item_key": fn, "hypothesis_id": boundary["id"], "essential": True}]
    assert _stamp(v, fn, proto, "PASS", _receipt(check="arity", prop="arity_bound", effect="support",
                                                 dependencies=dep), cat="function_prototype").accepted
    assert _stamp(v, fn, proto, "PASS", _receipt(check="trace", prop="observed_arguments", effect="support"),
                  cat="function_prototype").accepted
    # a stronger boundary claim takes the lead: the check that used the old one is stale
    _worker("tool_b", b).post_result(fn, {"start": fn, "end": "0x40b040"}, 1.0)
    end = time.time() + 3
    while time.time() < end:
        stamps = _state(clean_redis, fn, "function_prototype")["verifications"]
        if any(s.get("stale") for s in stamps):
            break
        time.sleep(0.05)
    by_check = {s["receipt"]["check_id"]: s for s in stamps}
    assert by_check["arity"]["stale"] is True and "depended on" in by_check["arity"]["stale_reason"]
    assert not by_check["trace"].get("stale")                 # independent evidence stays
    ver = _view_answer(b, fn, "function_prototype")["best"]["verification"]
    assert ver["supported"] == ["observed_arguments"]


# ------------------------------------------------------------- the SDK --

def test_a_crashing_check_abstains_and_the_rest_carry_on(clean_redis):
    b = _upload()
    v = _worker("check_alpha", b, is_validator=True)
    seen = []

    def on_verify(task):
        seen.append(task.item_key)
        if task.item_key == "0x40c000":
            raise RuntimeError("decoder exploded")
        for h in task.hypotheses:
            task.submit(h["id"], "PASS", _receipt(effect="support"))
    v.on_verify_handler = on_verify
    p = _worker("tool_a", b)
    for item in ("0x40c000", "0x40d000"):
        p.post_result(item, {"start": item, "end": hex(int(item, 16) + 0x20)}, 1.0)
        assert v.schedule_verification(item) is True
        assert v.schedule_verification(item) is False          # same candidates: not scheduled twice
    end = time.time() + 5
    while time.time() < end and v._tasks.unfinished_tasks:
        time.sleep(0.05)
    crashed = _state(clean_redis, "0x40c000")["verifications"]
    fine = _state(clean_redis, "0x40d000")["verifications"]
    assert [(s["verdict"], s["receipt"]["reason_code"]) for s in crashed] == [("ABSTAIN", "CHECKER_ERROR")]
    assert [s["verdict"] for s in fine] == ["PASS"]
    assert fine[0]["binary_id"] == b and fine[0]["context_id"] == _binary(b)["context_id"]
    assert v._coverage[b]["errors"] == 1 and v._coverage[b]["checked"] == 1


def test_verification_is_reported_apart_from_producer_completion(clean_redis):
    cat = f"vp_{uuid.uuid4().hex[:6]}"
    drained = threading.Event()

    producer = Worker(name="tool_a", category=cat, version="1.0")
    producer.on_binary_handler = lambda path, goals: producer.post_result("item1", {"v": 1}, 1.0)
    verifier = Worker(name="check_alpha", category=cat, version="1.0", is_validator=True)

    def on_verify(task):
        for h in task.hypotheses:
            task.submit(h["id"], "PASS", _receipt(effect="support", prop="value_checked"))
        drained.set()
    verifier.on_verify_handler = on_verify
    old_style = Worker(name="check_beta", category=cat, version="1.0", is_validator=True)
    old_style.on_update_handler = lambda *a: None
    for w in (producer, verifier, old_style):
        threading.Thread(target=w.run, daemon=True).start()
    end = time.time() + 5
    while time.time() < end and len(clean_redis.hkeys("xbin:active_workers")) < 3:
        time.sleep(0.05)
    time.sleep(0.3)
    b = _upload(cat)
    client = libxbin.XbinClient(url=REST)
    plan = client.wait_for_plan(b, timeout=20, poll_interval=0.2)
    assert drained.is_set()
    assert plan.producers_complete and plan.verification.state == "drained"
    assert plan.verification.outcomes == {f"{cat}/check_alpha": "complete", f"{cat}/check_beta": "event_driven"}
    assert plan.steps[f"{cat}/check_alpha"].verify["coverage"]["stamps_pass"] == 1
    assert client.wait_for_verification(b, timeout=5).verification.finished


def test_a_planned_verifier_that_is_not_running_is_unavailable():
    plan = planner.build_plan({"id": "b", "format": "elf", "arch": "x86_64"}, ["cat_x"], [
        planner.spec("tool_a", "cat_x"),
        planner.spec("check_alpha", "cat_x", is_validator=True),
        planner.spec("check_arm", "cat_x", is_validator=True, accepts={"arches": ["arm"]}),
        planner.spec("check_off", "cat_x", is_validator=True, verification={"enabled": False}),
    ])
    assert plan["steps"]["cat_x/check_arm"]["state"] == "skipped"      # [accepts] applies to verifiers too
    assert plan["steps"]["cat_x/check_off"]["reason"] == "verification disabled"
    plan["steps"]["cat_x/tool_a"]["state"] = "done"
    assert planner.start_verification(plan, alive=set()) == []
    assert planner.verification_drained(plan)
    assert planner.summary(plan)["verification"] == {"state": "partial",
                                                     "outcomes": {"cat_x/check_alpha": "unavailable"}}

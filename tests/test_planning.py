"""The orchestrator plans each upload and drives it to completion: it
dispatches work to registered workers (RUN events), catches up workers that
join late, records failures, and runs refinement rounds that ask tools to
re-examine single-source and disputed results.

Real orchestrator, real SDK event loops; the "tools" are in-test workers in
made-up categories. The test orchestrator runs with XBIN_AUTOSPAWN=0, so the
installed plugins (not running) are planned as skipped and never started.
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

REST = "http://localhost:8000"
UPLOADS = os.path.join(os.path.dirname(__file__), "..", "uploads")
X86_64_ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HH", 2, 62) + bytes(64)


def _cat():
    return f"plan_{uuid.uuid4().hex[:8]}"


def _worker(r, name, category, *, analyze=None, refine=None, update=None, is_validator=False):
    w = Worker(name=name, category=category, version="1.0", is_validator=is_validator)
    w.on_binary_handler = analyze and (lambda path, goals: analyze(w, path, goals))
    w.on_refine_handler = refine and (lambda path, items: refine(w, path, items))
    w.on_update_handler = update and (lambda *a: update(w, *a))
    threading.Thread(target=w.run, daemon=True).start()
    end = time.time() + 5
    while time.time() < end and not r.hget("xbin:active_workers", w.worker_id):
        time.sleep(0.05)
    time.sleep(0.3)                     # the orchestrator's join handling
    return w


def _upload(requested="", blob=None):
    name = f"plan_{uuid.uuid4().hex[:8]}.bin"
    blob = blob or X86_64_ELF + uuid.uuid4().bytes
    try:
        resp = requests.post(f"{REST}/api/v1/upload", files={"file": (name, blob)},
                             data={"requested_analyses": requested}, timeout=30)
    finally:
        path = os.path.join(UPLOADS, name)
        if os.path.exists(path):
            os.remove(path)
    resp.raise_for_status()
    return resp.json()


def _plan(binary_id, until_complete=True, timeout=15):
    end = time.time() + timeout
    while True:
        plan = requests.get(f"{REST}/api/v1/plan", params={"binary_id": binary_id}, timeout=10).json()
        if not until_complete or plan["phase"] == "complete" or time.time() > end:
            return plan
        time.sleep(0.1)


def _item(r, cat, key):
    raw = r.get(f"xbin:bb:{cat}:{key}")
    return json.loads(raw) if raw else None


def test_a_registered_tool_is_dispatched_and_the_plan_completes(clean_redis):
    cat = _cat()
    seen = []

    def analyze(w, path, goals):
        seen.append((path, goals))
        w.post_result("0x10", {"v": 1}, 1.0)

    _worker(clean_redis, "tool_a", cat, analyze=analyze)
    up = _upload(cat)
    plan = _plan(up["binary_id"])
    assert plan["phase"] == "complete", plan
    assert plan["categories"] == {cat: "requested"}
    assert plan["steps"][f"{cat}/tool_a"]["state"] == "done"
    assert plan["facts"] == {"format": "elf", "arch": "x86_64", "bits": 64, "endian": "little"}
    assert seen and seen[0][0].endswith(".bin") and cat in seen[0][1]
    assert _item(clean_redis, cat, "0x10")["binary_id"] == up["binary_id"]


def test_nothing_requested_plans_every_installed_analysis(clean_redis):
    cat = _cat()
    _worker(clean_redis, "tool_a", cat, analyze=lambda w, p, g: w.post_result("0x10", {"v": 1}, 1.0))
    up = _upload("")
    plan = _plan(up["binary_id"])
    assert plan["phase"] == "complete"
    assert plan["categories"][cat] == "everything (nothing requested)"
    assert plan["steps"][f"{cat}/tool_a"]["state"] == "done"
    # The installed plugins are planned too: not running here, so skipped --
    # and the ones that only handle ARM say so instead.
    installed = {p["category"] for p in requests.get(f"{REST}/api/v1/plugins/available").json()["plugins"]
                 if not (p["is_validator"] or p["is_ranker"])}
    assert installed <= set(plan["categories"])
    reasons = {k: st["reason"] for k, st in plan["steps"].items() if st["state"] == "skipped"}
    assert reasons and all(reasons.values())
    assert any("arm" in r and "x86_64" in r for r in reasons.values())


def test_a_tool_that_starts_after_the_upload_still_analyses_it(clean_redis):
    cat = _cat()
    up = _upload(cat)
    plan = _plan(up["binary_id"])
    assert plan["unserved"] == {cat: "no installed plugin produces it"} and plan["phase"] == "complete"
    _worker(clean_redis, "late", cat, analyze=lambda w, p, g: w.post_result("0x20", {"v": 2}, 1.0))
    time.sleep(0.5)
    plan = _plan(up["binary_id"])
    assert plan["steps"][f"{cat}/late"]["state"] == "done" and plan["unserved"] == {}
    assert _item(clean_redis, cat, "0x20")["binary_id"] == up["binary_id"]


def test_a_failing_tool_is_recorded_and_does_not_block_the_plan(clean_redis):
    cat = _cat()

    def analyze(w, path, goals):
        raise RuntimeError("no luck")

    _worker(clean_redis, "broken", cat, analyze=analyze)
    plan = _plan(_upload(cat)["binary_id"])
    st = plan["steps"][f"{cat}/broken"]
    assert plan["phase"] == "complete" and st["state"] == "failed" and "no luck" in st["detail"]


def test_refinement_asks_the_other_tools_and_agreement_raises_the_score(clean_redis):
    cat = _cat()
    asked = {}

    def a_analyze(w, path, goals):
        w.post_result("0x10", {"v": 1}, 1.0)        # both find it
        w.post_result("0x20", {"v": 1}, 1.0)        # only A finds it
        w.post_result("0x30", {"v": 1}, 1.0)        # they disagree

    def b_analyze(w, path, goals):
        w.post_result("0x10", {"v": 1}, 1.0)
        w.post_result("0x30", {"v": 2}, 1.0)

    def b_refine(w, path, items):
        asked.setdefault("b", []).extend((i["item_key"], tuple(i["reasons"])) for i in items)
        for i in items:
            if "uncorroborated" in i["reasons"]:
                w.post_result(i["item_key"], {"v": 1}, 1.0)     # looked again: agrees

    _worker(clean_redis, "tool_a", cat, analyze=a_analyze)       # no on_refine
    _worker(clean_redis, "tool_b", cat, analyze=b_analyze, refine=b_refine)
    up = _upload(cat)
    plan = _plan(up["binary_id"])
    assert plan["phase"] == "complete" and plan["round"] == 1, plan
    assert sorted(asked["b"]) == [("0x20", ("uncorroborated",)), ("0x30", ("conflicted",))]
    # A was asked about the dispute too, had no handler, and is not asked again.
    assert plan["steps"][f"{cat}/tool_a"]["refines"] is False
    assert plan["steps"][f"{cat}/tool_b"].get("refines") is not False
    top = _item(clean_redis, cat, "0x20")["hypotheses"][0]
    assert sorted(top["producers"]) == ["tool_a", "tool_b"]
    assert top["score"] == 0.75                                  # 1 - (1 - 0.5)^2: two tools at weight 0.5


def test_a_verifier_that_joins_late_reviews_what_is_already_there(clean_redis):
    cat = _cat()
    _worker(clean_redis, "tool_a", cat, analyze=lambda w, p, g: w.post_result("0x10", {"v": 1}, 1.0))
    up = _upload(cat)
    assert _plan(up["binary_id"])["phase"] == "complete"

    def update(w, category, item_key, new_hyp, top):
        if category == cat and new_hyp and new_hyp.get("backend") != "checker":
            w.submit_verification(target_id=top["id"], verdict="PASS", item_key=item_key, category=category)

    _worker(clean_redis, "checker", cat, update=update, is_validator=True)
    end = time.time() + 5
    while time.time() < end and not (_item(clean_redis, cat, "0x10") or {}).get("verifications"):
        time.sleep(0.05)
    stamps = _item(clean_redis, cat, "0x10")["verifications"]
    assert [s["verifier_name"] for s in stamps] == ["checker"]


def test_client_waits_for_the_plan(clean_redis):
    cat = _cat()
    _worker(clean_redis, "tool_a", cat,
            analyze=lambda w, p, g: (time.sleep(1.0), w.post_result("0x10", {"v": 1}, 1.0)))
    client = libxbin.XbinClient(url=REST)
    path = os.path.join(UPLOADS, f"plan_{uuid.uuid4().hex[:8]}.bin")
    os.makedirs(UPLOADS, exist_ok=True)
    with open(path, "wb") as f:
        f.write(X86_64_ELF + uuid.uuid4().bytes)
    try:
        job = client.upload_binary(path, goals=[cat])
        plan = client.wait_for_plan(job.binary_id, timeout=15)
    finally:
        os.remove(path)
    assert plan.complete and plan.steps[f"{cat}/tool_a"].state == "done"
    assert job.categories == [cat]
    current, binaries = client.binaries()
    b = next(b for b in binaries if b.id == job.binary_id)
    assert (b.format, b.arch, b.requested) == ("elf", "x86_64", [cat])

"""Reading results through the standard: binary identity, the per-function
view (/api/v1/functions, xbin.functions, client.functions) and the downstream
report built only on it."""
import hashlib
import inspect
import json
import threading
import time

import requests

import libxbin
from libxbin import report
from xbin.sdk import Worker
from xbin_orchestrator import standards as st

REST = "http://localhost:8000"


# --------------------------------------------------------------------------- #
# The view itself
# --------------------------------------------------------------------------- #
def _board(**items):
    return items


def test_view_carries_standard_fields_only():
    boards = {"signature_matching": {"0x00401000": {
        "status": "CONFLICTED", "binary_id": "B",
        "hypotheses": [
            {"id": "h1", "score": 0.98, "raw_conf": 0.98, "producers": ["tool_a", "tool_b"],
             "data": {"known_function": "memcpy", "library": "libc", "tool_secret": {"x": 1}}},
            {"id": "h2", "score": 0.95, "raw_conf": 1.0, "producers": ["tool_c"],
             "data": {"known_function": "memmove"}},
            {"id": "h3", "score": 0.9, "raw_conf": 1.0, "producers": ["legacy"],
             "data": {"name": "x"}, "schema_errors": ["`known_function` is required"]},
        ],
        "verifications": [{"target_id": "h1", "verdict": "PASS", "verifier_name": "v1"},
                          {"target_id": "h1", "verdict": "PASS", "verifier_name": "v1"},
                          {"target_id": "h2", "verdict": "FAIL", "verifier_name": "v2"}]}}}
    view = st.function_view(boards, {"id": "B"})
    (fn,) = view["functions"]
    assert fn["address"] == "0x401000"
    f = fn["findings"]["signature_matching"]
    assert f["status"] == "CONFLICTED"
    assert f["best"]["claim"] == {"known_function": "memcpy", "library": "libc"}   # no tool_secret
    assert f["best"]["producers"] == ["tool_a", "tool_b"] and f["best"]["verified_by"] == ["v1"]
    assert [a["claim"]["known_function"] for a in f["alternatives"]] == ["memmove"]  # broken one left out
    assert f["alternatives"][0]["rejected_by"] == ["v2"]


def test_view_joins_categories_by_address_and_filters_by_binary():
    boards = {
        "function_boundary": {"0x20": {"binary_id": "A", "status": "RESOLVED",
                                       "hypotheses": [{"id": "b", "data": {"end": "0x30", "size": 16}}]},
                              "0x10": {"binary_id": "OTHER", "status": "RESOLVED",
                                       "hypotheses": [{"id": "x", "data": {"end": "0x18", "size": 8}}]}},
        "cfg_generation": {"0x20": {"binary_id": "A", "status": "RESOLVED", "hypotheses": [{"id": "c", "data": {
            "nodes": [{"id": "0x20", "size": 16, "label": "tool label"}],
            "edges": [{"source": "0x20", "target": "0x20", "type": "jump", "weight": 3}]}}]}},
        "my_free_form_category": {"0x20": {"hypotheses": [{"id": "z", "data": "anything"}]}},
    }
    view = st.function_view(boards, {"id": "A"})
    assert [f["address"] for f in view["functions"]] == ["0x20"]          # other binary excluded
    findings = view["functions"][0]["findings"]
    assert set(findings) == {"function_boundary", "cfg_generation"}       # free-form not in the view
    cfg = findings["cfg_generation"]["best"]["claim"]
    assert cfg == {"nodes": [{"id": "0x20", "size": 16}],
                   "edges": [{"source": "0x20", "target": "0x20", "type": "jump"}]}


# --------------------------------------------------------------------------- #
# Binary identity and the API, end to end
# --------------------------------------------------------------------------- #
def _upload(name, blob):
    resp = requests.post(f"{REST}/api/v1/upload", files={"file": (name, blob)})   # no analyses: no plugin spawning
    assert resp.status_code == 200, resp.text
    return resp.json()["binary_id"]


def _worker(name, cat, binary_id=""):
    w = Worker(name=name, category=cat, version="1.0")
    assert w.register() is True
    w.binary_id = binary_id
    return w


def test_upload_identifies_the_binary(clean_redis):
    blob = b"\x7fELF-not-really-" + bytes(range(64))
    bid = _upload("one.bin", blob)
    assert bid == hashlib.sha256(blob).hexdigest()
    body = requests.get(f"{REST}/api/v1/binaries").json()
    assert body["current"] == bid and body["binaries"][0]["filename"] == "one.bin"


def test_sdk_attributes_posts_to_the_binary_its_handling(clean_redis):
    # A real worker event loop: the RUN dispatched to it carries the id, the
    # handler posts without mentioning it, and the item ends up attributed to
    # that binary.
    w = Worker(name="evt_tool", category="signature_matching", version="1.0")
    w.on_binary_handler = lambda path, goals: w.post_result(0x40, {"known_function": "f"}, 1.0)
    threading.Thread(target=w.run, daemon=True).start()
    time.sleep(1.0)
    clean_redis.publish("xbin:events", json.dumps({"type": "RUN", "target": "signature_matching/evt_tool",
                                                   "mode": "analyze", "filename": "x", "path": "/x",
                                                   "requested": [], "binary_id": "feedbeef"}))
    end = time.time() + 5
    while time.time() < end and not clean_redis.get("xbin:bb:signature_matching:0x40"):
        time.sleep(0.05)
    w._is_running = False
    state = json.loads(clean_redis.get("xbin:bb:signature_matching:0x40"))
    assert state["binary_id"] == "feedbeef"


def test_a_new_binary_supersedes_an_item_instead_of_competing(clean_redis):
    _worker("t1", "signature_matching", "A" * 64).post_result(0x40, {"known_function": "old"}, 1.0)
    _worker("t2", "signature_matching", "B" * 64).post_result(0x40, {"known_function": "new"}, 1.0)
    state = json.loads(clean_redis.get("xbin:bb:signature_matching:0x40"))
    assert state["binary_id"] == "B" * 64
    assert [h["data"]["known_function"] for h in state["hypotheses"]] == ["new"]


def test_client_functions_and_report(clean_redis):
    bid = _upload("demo.bin", b"demo-binary-bytes")
    _worker("bound_a", "function_boundary", bid).post_result(0x1000, {"size": 0x20, "name_hint": "sub_1000"}, 1.0)
    _worker("bound_b", "function_boundary", bid).post_result("0x00001000", {"end": "0x1020"}, 0.9)
    _worker("sig_a", "signature_matching", bid).post_result(0x1000, {"known_function": "memcpy",
                                                                       "tool_secret": 1}, 1.0)
    _worker("eq_a", "equation_recovery", bid).post_result(0x2000, {"recovered_expression": "x + 1"}, 0.9)
    _worker("proto_a", "function_prototype", bid).post_result(0x1000, {
        "return_type": "void *", "parameters": [{"name": "d", "type": "void *"}, {"type": "const void *"},
                                                {"type": "size_t"}]}, 0.9)
    _worker("calls_a", "call_graph", bid).post_result(0x2000, {"callees": ["0x1000"]}, 0.9)
    _worker("imp_a", "imports", bid).post_result("memcpy@GLIBC_2.14", {"library": "libc.so.6"}, 0.9)
    _worker("imp_b", "imports", bid).post_result("memcpy", {}, 0.9)
    _worker("prop_a", "binary_properties", bid).post_result("pie", {"value": True}, 0.9)
    _worker("str_a", "strings", bid).post_result(0x3000, {"value": "hello", "encoding": "ascii"}, 0.9)
    time.sleep(0.3)

    view = libxbin.XbinClient().functions()
    assert view.binary.id == bid and view.binary.filename == "demo.bin"
    assert [f.address for f in view.functions] == ["0x1000", "0x2000"]
    fn = view["0x1000"]
    assert (fn.end, fn.size, fn.name) == ("0x1020", 0x20, "memcpy")
    assert fn.findings["function_boundary"].best.producers == ["bound_a", "bound_b"]
    assert view["0x2000"].expression == "x + 1"
    assert [p["class"] for p in fn.prototype["parameters"]] == ["pointer", "pointer", "int"]
    assert fn.declaration == "void * memcpy(void * d, const void *, size_t)"
    assert view["0x2000"].callees == ["0x1000"] and fn.callees is None
    assert view.imports == ["memcpy"] and view.properties == {"pie": True}
    assert view.strings == {"0x3000": "hello"}
    assert view.item("imports", "memcpy").finding.best.producers == ["imp_a", "imp_b"]

    s = report.summarize(view)
    assert s["functions"] == 2 and s["corroborated"]["function_boundary"] == 1 and s["named"] == 1
    text = report.render(view)
    assert "demo.bin" in text and "memcpy" in text and "B2" in text
    assert "properties  pie=yes" in text and "imports 1 (1 by >1 tool)" in text and "(3 args) -> void *" in text
    # The export round-trips, and carries no tool-specific field.
    exported = json.dumps(__import__("dataclasses").asdict(view))
    assert "tool_secret" not in exported               # extras never leave the producer
    assert "sub_1000" in exported                      # name_hint is a standard field
    again = libxbin.client.parse_function_view(json.loads(exported))
    assert again["0x1000"].name == "memcpy"
    assert again.imports == ["memcpy"] and again.properties == {"pie": True}

    assert requests.get(f"{REST}/api/v1/functions", params={"binary_id": "nope"}).status_code == 404


def test_report_is_built_on_the_standard_view_alone():
    # The downstream application may use only the per-function view: no raw
    # blackboard, no display declarations, no hypothesis payloads.
    src = inspect.getsource(report)
    for forbidden in ("get_blackboard", "get_display", "get_summary", "get_analysis", "/api/v1/blackboard",
                      ".data", "top_hypothesis"):
        assert forbidden not in src, forbidden

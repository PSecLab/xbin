"""Transfer checks on hand-encoded x86-64 fixtures. Needs the verification
base's packages; runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/cfg_generation/cfg_validator
"""
import os
import sys
import types

import pytest

pytest.importorskip("capstone")
pytest.importorskip("unicorn")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import cfg_validator as cv  # noqa: E402
import vrank  # noqa: E402
from vcheck import LocalTask, attach  # noqa: E402
from vimage import Image  # noqa: E402

FX = {
    # 0x3000 cmp edi,7; 0x3003 jbe 0x3020; 0x3005 mov eax,1; 0x300a ret
    "cfg": (0x3000, "83ff07761bb801000000c3"),
    # 0x3020 call 0x3100; 0x3025 add eax,1; 0x3028 ret
    "cfg2": (0x3020, "e8db00000083c001c3"),
    # 0x3100 mov eax,2; ret
    "callee": (0x3100, "b802000000c3"),
    # 0x3200 test edi,edi; 0x3202 jne 0x3210; 0x3204 call 0x3300; 0x3209 ret
    "exitcall": (0x3200, "85ff750ce8f7000000c3"),
    # 0x3210 xor eax,eax; ret
    "exitcall2": (0x3210, "31c0c3"),
    # 0x3300 ud2  (never returns)
    "noret": (0x3300, "0f0b"),
    # 0x3400 jmp 0x3100  (frame_dummy-style tail call into another function)
    "tail": (0x3400, "e9fbfcffff"),
}


def _code():
    code = bytearray(0x1000)
    for va, hx in FX.values():
        b = bytes.fromhex(hx)
        code[va - 0x3000:va - 0x3000 + len(b)] = b
    return bytes(code)


FX_IMAGE = _code()


def _image(arch="x86_64"):
    return Image.raw([(0x3000, FX_IMAGE, "rx")], arch=arch)


@pytest.fixture(scope="module")
def env():
    return attach(_image())


def g(nodes, edges):
    return {"nodes": [dict({"id": hex(n)}, **({"size": s} if s else {})) for n, s in nodes],
            "edges": [{"source": hex(a), "target": hex(b)} for a, b in edges]}


GOOD = g([(0x3000, 5), (0x3005, 6), (0x3020, 9)], [(0x3000, 0x3005), (0x3000, 0x3020)])
SPLIT = g([(0x3000, 5), (0x3005, 6), (0x3020, 5), (0x3025, 4)],
          [(0x3000, 0x3005), (0x3000, 0x3020), (0x3020, 0x3025)])
NO_TAKEN = g([(0x3000, 5), (0x3005, 6)], [(0x3000, 0x3005)])
CALL_TERMINAL = g([(0x3000, 5), (0x3005, 6), (0x3020, 5)], [(0x3000, 0x3005), (0x3000, 0x3020)])


def check(env, entry, graphs, **kw):
    img, dec, run, _ = env
    rows = cv.check_graph(img, dec, run, entry, [(f"h{i}", d) for i, d in enumerate(graphs)], **kw)
    task = LocalTask("cfg_generation", hex(entry), [{"id": f"h{i}"} for i in range(len(graphs))])
    for hid, verdict, r in rows:
        task.submit(hid, verdict, r)
    return {hid: (v, r) for hid, v, r, _ in task.submissions}, task


def test_missing_taken_edge_is_refuted_with_a_seven_eight_experiment(env):
    res, task = check(env, 0x3000, [GOOD, NO_TAKEN])
    assert res["h0"][0] == "PASS"
    v, r = res["h1"]
    assert v == "FAIL" and not r["conditional"] and r["witness"]["missing"][0]["requires"] == "0x3020"
    exp = r["witness"]["local_experiment"]
    assert exp["conditional"] and [c["successor"] for c in exp["cases"]] == ["0x3020", "0x3005"]
    scores, _ = vrank.rank(task.as_item({"h0": 0.5, "h1": 0.9}), {cv.CHECK: 1})
    assert scores["h1"][0] < 0 < scores["h0"][0]


def test_split_and_merged_blocks_are_the_same_flow(env):
    res, _ = check(env, 0x3000, [GOOD, SPLIT])
    assert res["h0"][0] == res["h1"][0] == "PASS"


def test_returning_call_treated_as_terminal_is_refuted(env):
    res, _ = check(env, 0x3000, [CALL_TERMINAL])
    v, r = res["h0"]
    assert v == "FAIL" and r["witness"]["missing"][0]["kind"] == "call-continuation"
    assert r["witness"]["missing"][0]["requires"] == "0x3025"


def test_a_call_that_never_returns_needs_no_continuation(env):
    terminal = g([(0x3200, 4), (0x3204, 5), (0x3210, 3)], [(0x3200, 0x3204), (0x3200, 0x3210)])
    res, _ = check(env, 0x3200, [terminal])
    assert res["h0"][0] == "ABSTAIN" and res["h0"][1]["reason_code"] == "TRANSFER_UNDECIDED"


def test_extra_edges_are_not_refuted(env):
    extra = g([(0x3000, 5), (0x3005, 6), (0x3020, 9), (0x3100, 6)],
              [(0x3000, 0x3005), (0x3000, 0x3020), (0x3005, 0x3100)])
    assert check(env, 0x3000, [extra])[0]["h0"][0] == "PASS"


def test_unsupported_isa_and_preflight():
    img, dec, run, _ = attach(_image(arch="arm"))
    rows = cv.check_graph(img, dec, run, 0x3000, [("h0", GOOD)])
    assert rows[0][2]["reason_code"] == "UNSUPPORTED_ISA"
    img, dec, run, _ = attach(_image())
    rows = cv.check_graph(img, dec, run, 0x3000, [("h0", GOOD)], profile="preflight")
    assert rows[0][1] == "ABSTAIN" and rows[0][2]["method"] == "preflight"


def test_tail_call_to_another_function_is_not_an_edge(env):
    v, r = check(env, 0x3400, [g([(0x3400, 5)], [])])[0]["h0"]
    assert v == "PASS" and r["coverage"]["tail_transfers"][0]["to"] == "0x3100"


def test_overlapping_blocks_are_the_same_flow(env):
    # 0x3020 (call; add; ret) declared as one 9-byte block that runs through the
    # separately claimed 0x3025 block: no 0x3020 -> 0x3025 edge is needed
    overlap = g([(0x3000, 5), (0x3005, 6), (0x3020, 9), (0x3025, 4)], [(0x3000, 0x3005), (0x3000, 0x3020)])
    assert check(env, 0x3000, [overlap])[0]["h0"][0] == "PASS"
    short = g([(0x3000, 5), (0x3005, 6), (0x3020, 5), (0x3025, 4)], [(0x3000, 0x3005), (0x3000, 0x3020)])
    assert check(env, 0x3000, [short])[0]["h0"][0] == "FAIL"


def test_fill_entry_contradicts_only_conditionally():
    code = bytearray(FX_IMAGE)
    code[0x500:0x502] = b"\x90\x90"                      # 0x3500: nop; nop; then falls into 0x3502
    code[0x502:0x502 + 11] = bytes.fromhex("83ff07761bb801000000c3")
    img, dec, run, _ = attach(Image.raw([(0x3000, bytes(code), "rx")]))
    _, v, r = cv.check_graph(img, dec, run, 0x3500, [("h0", g([(0x3500, 2)], []))])[0]
    assert v == "FAIL" and r["conditional"] and r["reason_code"] == "STARTS_WITH_PADDING"

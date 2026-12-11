"""Owned direct calls on hand-encoded x86-64 fixtures. Needs the verification
base's packages; runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/call_graph/call_validator
"""
import os
import sys
import types

import pytest

pytest.importorskip("capstone")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import call_validator as cv  # noqa: E402
import vrank  # noqa: E402
from vcheck import LocalTask, attach  # noqa: E402
from vimage import Image  # noqa: E402

FX = {
    # 0x4000 push rbx; call 0x4100; test eax,eax; je 0x4012; call 0x4180; pop rbx; ret
    "f": (0x4000, "53e8fa00000085c07408e8710100005bc3"),
    "one": (0x4100, "b801000000c3"),                    # mov eax,1; ret
    "zero": (0x4180, "31c0c3"),                         # xor eax,eax; ret
    # 0x4200 call 0x4280; jmp 0x4100          (tail call to 0x4100)
    "g": (0x4200, "e87b000000e9f6feffff"),
    "h": (0x4280, "c3"),
    # 0x4300 push rbx; call 0x4380; call 0x4100; pop rbx; ret   (0x4380 never returns)
    "dies": (0x4300, "53e87a000000e8f5fdffff5bc3"),
    "abort": (0x4380, "0f0b"),
    # 0x4600 sub rsp,8; call 0x4680 (a PLT-style stub that never returns, like
    # __stack_chk_fail); then the NEXT function: push rbx; call 0x4100; pop rbx; ret
    "canary": (0x4600, "4883ec08e87700000053e8f1faffff5bc3"),
    "stub": (0x4680, "ff2500010000"),                    # jmp [rip+0x100]
}


def _image(arch="x86_64"):
    code = bytearray(0x1000)
    for va, hx in FX.values():
        b = bytes.fromhex(hx)
        code[va - 0x4000:va - 0x4000 + len(b)] = b
    return Image.raw([(0x4000, bytes(code), "rx")], arch=arch)


@pytest.fixture(scope="module")
def env():
    return attach(_image())


def check(env, entry, sets, **kw):
    img, dec, _, _ = env
    rows = cv.check_function(img, dec, entry, [(f"h{i}", s) for i, s in enumerate(sets)], **kw)
    task = LocalTask("call_graph", hex(entry), [{"id": f"h{i}"} for i in range(len(sets))])
    for hid, verdict, r in rows:
        task.submit(hid, verdict, r)
    return {hid: (v, r) for hid, v, r, _ in task.submissions}, task


def test_omitted_owned_callee_is_attributed_and_refuted(env):
    res, task = check(env, 0x4000, [["0x4100", "0x4180"], ["0x4100"]])
    assert res["h0"][0] == "PASS"
    v, r = res["h1"]
    assert v == "FAIL" and not r["conditional"]
    w = r["witness"]["missing"][0]
    assert w["target"] == "0x4180" and w["call"].startswith("0x400a") and w["frame"] == "SP0-0x8"
    scores, _ = vrank.rank(task.as_item({"h0": 0.5, "h1": 0.9}), {cv.CHECK: 1})
    assert scores["h1"][0] < 0 < scores["h0"][0]


def test_tail_called_function_is_not_a_callee_and_extras_stand(env):
    res, _ = check(env, 0x4200, [["0x4280"], ["0x4280", "0x4100"]])
    assert res["h0"][0] == "PASS"
    v, r = res["h1"]
    assert v == "PASS" and "not refuted" in r["summary"]


def test_calls_after_a_call_that_never_returns_are_undecided(env):
    res, _ = check(env, 0x4300, [["0x4380"]])
    v, r = res["h0"]
    assert v == "ABSTAIN" and r["reason_code"] == "PARTIAL_OWNERSHIP"
    assert r["coverage"]["undecided_calls"][0]["target"] == "0x4100"


def test_unsupported_isa():
    img, dec, _, _ = attach(_image(arch="arm"))
    assert cv.check_function(img, dec, 0x4000, [("h0", [])])[0][2]["reason_code"] == "UNSUPPORTED_ISA"


def test_code_after_an_unknown_callee_belongs_to_nobody_until_a_return_grounds_it(env):
    res, _ = check(env, 0x4600, [["0x4680"]])
    v, r = res["h0"]
    assert v == "ABSTAIN" and r["coverage"]["undecided_calls"][0]["target"] == "0x4100"

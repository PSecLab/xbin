"""Register-use checks on hand-encoded x86-64 fixtures. Needs the verification
base's packages; runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/function_prototype/prototype_validator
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

import prototype_validator as pv  # noqa: E402
from vcheck import attach  # noqa: E402
from vimage import Image  # noqa: E402

FX = {
    "one": (0x4100, "b801000000c3"),                               # mov eax,1; ret
    "args": (0x4400, "8d043701d0c3"),                              # lea eax,[rdi+rsi]; add eax,edx; ret
    # push rbp; mov rbp,rsp; mov [rbp-4],edi; mov [rbp-8],esi; mov eax,[rbp-4]; pop rbp; ret   (-O0 spills)
    "spill": (0x4420, "554889e5897dfc8975f88b45fc5dc3"),
    "pad": (0x4440, "52e8bafcffff5ac3"),                           # push rdx; call 0x4100; pop rdx; ret
    # sub rsp,0xd8; mov [rsp+8],rsi; test al,al; je ..; movaps [rsp+0x50],xmm0; add rsp,0xd8; ret
    "vararg": (0x4460, "4881ecd8000000488974240884c074100f294424504881c4d8000000c3"),
    "fp": (0x44a0, "f30f58c1c3"),                                  # addss xmm0,xmm1; ret
    "caller": (0x4500, "4883ec08e8f7feffff83c0014883c408c3"),      # call 0x4400; add eax,1 (uses the value)
    "vcaller": (0x4520, "4883ec08e81700000031c04883c408c3"),       # call 0x4540; xor eax,eax
    "vcallee": (0x4540, "893d00100000c3"),                         # mov [rip+0x1000],edi; ret
    # nop dword ptr [rax]; nop word ptr cs:[rax+rax] -- fill, as between functions
    "fill": (0x4560, "0f1f00662e0f1f840000000000"),
}


def P(*classes, **kw):
    return dict({"return_type": kw.pop("ret", "int"), "parameters": [{"type": c, "class": c} for c in classes]},
                **kw)


@pytest.fixture(scope="module")
def env():
    code = bytearray(b"\xcc" * 0x1000)          # int3 fill, as linkers pad
    for va, hx in FX.values():
        b = bytes.fromhex(hx)
        code[va - 0x4000:va - 0x4000 + len(b)] = b
    img = Image.raw([(0x4000, bytes(code), "rx")])
    img.sections = [(".text", 0x4000, 0x1000, 0x6)]
    img, dec, run, _ = attach(img)
    return img, dec, pv.CallSites(img, dec)


def check(env, entry, protos):
    img, dec, sites = env
    rows = pv.check_prototype(img, dec, entry, [(f"h{i}", p) for i, p in enumerate(protos)], sites)
    return {(hid, r["check_id"]): (v, r) for hid, v, r in rows}


def test_third_argument_read_refutes_a_two_parameter_prototype(env):
    res = check(env, 0x4400, [P("int", "int", "int"), P("int", "int")])
    assert res[("h0", pv.SHAPE)][0] == "PASS"
    v, r = res[("h1", pv.SHAPE)]
    assert v == "FAIL" and not r["conditional"] and r["witness"]["register"] == "rdx"
    assert "add eax, edx" in r["witness"]["reads"]


def test_spills_count_pushes_and_call_clobbers_do_not(env):
    assert check(env, 0x4420, [P("int")])[("h0", pv.SHAPE)][0] == "FAIL"        # -O0 spills both
    assert check(env, 0x4420, [P("int", "pointer")])[("h0", pv.SHAPE)][0] == "PASS"
    assert check(env, 0x4440, [P()])[("h0", pv.SHAPE)][0] == "PASS"               # push rdx is alignment


def test_unknown_class_can_hold_either_kind_and_floats_count_separately(env):
    assert check(env, 0x44a0, [P("float", "float")])[("h0", pv.SHAPE)][0] == "PASS"
    assert check(env, 0x44a0, [P("float", "unknown")])[("h0", pv.SHAPE)][0] == "PASS"
    assert check(env, 0x44a0, [P("int", "int")])[("h0", pv.SHAPE)][0] == "FAIL"


def test_variadic_convention(env):
    v, r = check(env, 0x4460, [P("pointer")])[("h0", pv.SHAPE)]
    assert v == "FAIL" and r["reason_code"] == "READS_VARIADIC_COUNT"
    v, r = check(env, 0x4460, [P("pointer", variadic=True)])[("h0", pv.SHAPE)]
    assert v == "ABSTAIN" and r["reason_code"] == "VARIADIC_SPILL"


def test_aggregates_abstain(env):
    assert check(env, 0x4400, [P("aggregate")])[("h0", pv.SHAPE)][1]["reason_code"] == "AGGREGATE_CLASSIFICATION"


def test_callers_use_of_the_return_value_is_a_field_check(env):
    res = check(env, 0x4400, [P("int", "int", "int", ret="void"), P("int", "int", "int")])
    v, r = res[("h0", pv.RET)]
    assert v == "FAIL" and r["scope"] == {"kind": "field", "field": "return_type"} and r["conditional"]  # one site
    assert r["witness"]["uses"][0]["use"].endswith("add eax, 1")
    assert res[("h1", pv.RET)][0] == "PASS"
    # a caller that overwrites eax says nothing
    assert (("h0", pv.RET)) not in check(env, 0x4540, [P("int", ret="void")])


def test_the_process_entry_is_not_a_called_function(env):
    img, dec, sites = env
    img.kind, img.entry = "elf", 0x4400
    try:
        _, v, r = pv.check_prototype(img, dec, 0x4400, [("h0", P("int"))], sites)[0]
    finally:
        img.kind, img.entry = "raw", 0
    assert v == "ABSTAIN" and r["reason_code"] == "PROCESS_ENTRY"


def test_fill_is_not_a_variadic_entry(env):
    v, r = check(env, 0x4560, [P("int")])[("h0", pv.SHAPE)]
    assert v == "ABSTAIN" and r["reason_code"] == "STARTS_WITH_PADDING"
    img, dec, _ = env
    assert pv._reads(dec.decode(0x4560)) == set()

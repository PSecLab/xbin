"""Jump-table slices executed on hand-encoded x86-64 fixtures. Needs the
verification base's packages; runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/indirect_branch/target_validator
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

import target_validator as tv  # noqa: E402
import vrank  # noqa: E402
from vcheck import LocalTask, attach  # noqa: E402
from vimage import Image  # noqa: E402

FX = {
    # 0x2000 (control bound, signed relative table at 0x5000):
    #   lea eax,[rdi-1]; cmp eax,3; ja 0x2080; lea rdx,[rip+0x5000];
    #   movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax          (jmp at 0x2016)
    "switch": (0x2000, "8d47ff83f8037778488d15f12f0000486304824801d0ffe0"),
    # cases: 0x2040 mov eax,10;ret  0x2048 mov eax,20;ret  0x2050 mov eax,30;ret
    "cases": (0x2040, "b80a000000c39090b814000000c39090b81e000000c3"),
    "default": (0x2080, "31c0c3"),                             # xor eax,eax; ret
    # table: 0x2040, 0x2048, 0x2050, 0x2040 (a duplicate entry), relative to 0x5000
    "table1": (0x5000, "40d0ffff48d0ffff50d0ffff40d0ffff"),
    # 0x2100 (data bound, no compare): and edi,7; lea rdx,[rip+0x5040];
    #   movsxd rax,[rdx+rdi*4]; add rax,rdx; jmp rax            (jmp at 0x2111)
    "mask": (0x2100, "83e707488d15362f0000486304ba4801d0ffe0"),
    # 0x2140.. five `mov eax,i; ret` bodies, 8 bytes apart
    "mcases": (0x2140, "b800000000c39090b801000000c39090b802000000c39090b803000000c39090b804000000c3"),
    # table: 0x2140 0x2148 0x2150 0x2158 0x2140 0x2148 0x2160 0x2140
    "table2": (0x5040, "00d1ffff08d1ffff10d1ffff18d1ffff00d1ffff08d1ffff20d1ffff00d1ffff"),
    # 0x2200: mov rax,[rdi+8]; jmp rax                         (a pointer, no bound)
    "ptr": (0x2200, "488b4708ffe0"),
}
SWITCH, MASK, PTR = 0x2016, 0x2111, 0x2204


def _image(arch="x86_64"):
    code, data = bytearray(0x1400), bytearray(0x100)
    for va, hx in FX.values():
        b = bytes.fromhex(hx)
        buf, base = (data, 0x5000) if va >= 0x5000 else (code, 0x1000)
        buf[va - base:va - base + len(b)] = b
    return Image.raw([(0x1000, bytes(code), "rx"), (0x5000, bytes(data), "r")], arch=arch)


@pytest.fixture(scope="module")
def env():
    return attach(_image())


def check(env, pc, entry, target_sets, **kw):
    img, dec, run, _ = env
    rows = tv.check_branch(img, dec, run, pc, [(f"h{i}", t) for i, t in enumerate(target_sets)], [entry], **kw)
    task = LocalTask("indirect_branch", hex(pc), [{"id": f"h{i}"} for i in range(len(target_sets))])
    for hid, verdict, r in rows:
        task.submit(hid, verdict, r)
    return {hid: (v, r) for hid, v, r, _ in task.submissions}, task


def test_control_bound_switch_distinguishes_two_plausible_sets(env):
    full = ["0x2040", "0x2048", "0x2050"]
    short = ["0x2040", "0x2048"]                     # omits case 3's target
    res, task = check(env, SWITCH, 0x2000, [full, short])
    v, r = res["h0"]
    assert v == "PASS" and r["coverage"]["enumerated"] and r["coverage"]["index_domain"] == 4
    assert r["witness"]["guard"]["dispatched"] is False          # index 4 goes to the default
    v, r = res["h1"]
    assert v == "FAIL" and r["effect"] == "contradiction" and r["conditional"] is False
    w = r["witness"]
    assert w["target"] == "0x2050" and w["index"] == 2 and w["argument"] == {"rdi": "0x3"}
    assert w["reads"][0]["address"] == "0x5008" and w["reads"][0]["memory"] == "immutable"
    scores, _ = vrank.rank(task.as_item({"h0": 0.6, "h1": 0.9}), {tv.CHECK: 1})
    assert scores["h1"][0] < 0 < scores["h0"][0]
    assert "System V" in " ".join(scores["h1"][1]["contradicted_by"][0]["assumptions"])


def test_extra_targets_are_reported_not_refuted(env):
    res, _ = check(env, SWITCH, 0x2000, [["0x2040", "0x2048", "0x2050", "0x2080"]])
    v, r = res["h0"]
    assert v == "PASS" and "cannot refute" in r["summary"]


def test_data_bound_mask_table_with_duplicates(env):
    every = ["0x2140", "0x2148", "0x2150", "0x2158", "0x2160"]
    res, task = check(env, MASK, 0x2100, [every, every[:4], every[1:]])
    assert res["h0"][0] == "PASS" and res["h0"][1]["coverage"]["distinct_targets"] == 5
    v, r = res["h1"]
    assert v == "FAIL" and r["witness"]["index"] == 6 and r["witness"]["target"] == "0x2160"
    assert r["witness"]["reads"][0]["address"] == "0x5058"        # 0x5040 + 6*4
    v, r = res["h2"]
    assert v == "FAIL" and r["witness"]["target"] == "0x2140"
    # the original contradicts both short candidates; the full one still stands
    scores, summary = vrank.rank(task.as_item(), {tv.CHECK: 1})
    assert summary["contradicted"] == 2 and not summary["all_contradicted"]


def test_every_candidate_contradicted(env):
    res, task = check(env, MASK, 0x2100, [["0x2140"], ["0x2148", "0x2150"]])
    assert all(v == "FAIL" for v, _ in res.values())
    assert vrank.rank(task.as_item(), {tv.CHECK: 1})[1]["all_contradicted"]


def test_unbounded_pointer_is_unresolved(env):
    res, _ = check(env, PTR, 0x2200, [["0x2040"], ["0x2048"]])
    assert {v for v, _ in res.values()} == {"ABSTAIN"}
    assert res["h0"][1]["reason_code"] == "NO_INDEX_BOUND"


def test_forced_index_without_an_argument_root_is_conditional(env):
    # entered mid-function (after the lea that ties the index to rdi): the
    # index is forced at the bound, so a missing target is only conditional
    img, dec, run, _ = env
    rows = tv.check_branch(img, dec, run, SWITCH, [("h0", ["0x2040"])], [0x2003])
    v, r = rows[0][1], rows[0][2]
    assert v == "FAIL" and r["conditional"] is True and r["witness"]["origin"] == "forced"


def test_unsupported_isa_and_preflight(env):
    img, dec, run, _ = attach(_image(arch="arm"))
    rows = tv.check_branch(img, dec, run, SWITCH, [("h0", [])], [0x2000])
    assert rows[0][2]["reason_code"] == "UNSUPPORTED_ISA"
    img, dec, run, _ = env
    rows = tv.check_branch(img, dec, run, SWITCH, [("h0", [])], [0x2000], profile="preflight")
    assert rows[0][2]["method"] == "preflight" and rows[0][1] == "ABSTAIN"

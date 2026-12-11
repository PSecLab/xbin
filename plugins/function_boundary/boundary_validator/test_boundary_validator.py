"""Function Interface Analysis on hand-encoded x86-64 fixtures. Needs the
verification base's packages (capstone, unicorn, pyelftools); runs without
Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/function_boundary/boundary_validator
"""
import os
import sys
import types

import pytest

pytest.importorskip("capstone")
pytest.importorskip("unicorn")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:                  # the SDK needs grpc; the checks do not
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import boundary_validator as bv  # noqa: E402
import vrank  # noqa: E402
from vcheck import LocalTask, attach  # noqa: E402
from vimage import Image  # noqa: E402

# Assembled once (keystone) and kept as bytes; the listing is the source.
FX = {
    # 0x1000: push rbx; mov ebx,edi; call 0x1100; mov eax,ebx; pop rbx; ret
    "main": (0x1000, "5389fbe8f800000089d85bc3"),
    # 0x1100: mov eax,1; ret
    "callee": (0x1100, "b801000000c3"),
    # 0x1200: push rbx; sub rsp,32; test edi,edi; jne 0x1300; add rsp,32; pop rbx; ret
    "coldparent": (0x1200, "534883ec2085ff0f85f30000004883c4205bc3"),
    # 0x1300: add rsp,32; pop rbx; ret          (the cold fragment of 0x1200)
    "cold": (0x1300, "4883c4205bc3"),
    # 0x1400: lea eax,[rdi+1]; ret               (leaf, no prologue)
    "leaf": (0x1400, "8d4701c3"),
    # 0x1500: push rbx; mov ebx,edi; pop rbx; jmp 0x1100   (tail transfer)
    "tail": (0x1500, "5389fb5be9f7fbffff"),
    # 0x1600: push rbx; mov [rdx],rsp; mov rax,[rcx]; mov [rax],rsi; pop rbx; ret
    #         (the frame's address escapes, then a store through an unknown pointer)
    "alias": (0x1600, "53488922488b014889305bc3"),
    # 0x1680: push rbx; mov rax,[rdx]; mov [rax],rsi; pop rbx; ret   (nothing escaped)
    "store": (0x1680, "53488b024889305bc3"),
    # 0x1700: test edi,edi; je 0x170a; mov eax,2; ret; xor eax,eax; ret
    "noprologue": (0x1700, "85ff7406b802000000c331c0c3"),
    # 0x170d: nop dword [rax]; nop  (fill up to 0x1712), then 0x1712: ret
    "fill": (0x170d, "0f1f0090c3"),
}
ENTRIES = {0x1000, 0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600, 0x1680, 0x1700}


def _image(arch="x86_64"):
    code = bytearray(0x1000)
    for va, hx in FX.values():
        b = bytes.fromhex(hx)
        code[va - 0x1000:va - 0x1000 + len(b)] = b
    return Image.raw([(0x1000, bytes(code), "rx")], arch=arch)


@pytest.fixture(scope="module")
def env():
    return attach(_image())


def check(env, start, ends, entries=ENTRIES, **kw):
    img, dec, run, _ = env
    rows = bv.check_item(img, dec, run, start, [(f"h{i}", e) for i, e in enumerate(ends)], entries, **kw)
    task = LocalTask("function_boundary", hex(start), [{"id": f"h{i}"} for i in range(len(ends))])
    for hid, verdict, r in rows:
        task.submit(hid, verdict, r)
    return task


def only(task, hid, check_id):
    rows = [(v, r) for h, v, r, _ in task.submissions if h == hid and r["check_id"] == check_id]
    assert len(rows) == 1, rows
    return rows[0]


def test_epilogue_split_is_contradicted_by_owned_code_past_end(env):
    # A: [0x1000, 0x100c) -- the whole function. B: ends at the `pop rbx`
    # another tool proposed as an entry.
    task = check(env, 0x1000, [0x100c, 0x100a], entries=ENTRIES | {0x100a})
    for h in ("h0", "h1"):
        v, r = only(task, h, "boundary.entry")
        assert v == "PASS" and r["reason_code"] == "NORMAL_RETURN"
    v, r = only(task, "h0", "boundary.extent")
    assert v == "PASS" and r["effect"] == "support"
    v, r = only(task, "h1", "boundary.extent")
    assert v == "FAIL" and r["effect"] == "contradiction" and not r["conditional"]
    assert r["reason_code"] == "OWNED_CODE_PAST_END"
    assert "pop rbx" in r["witness"]["first_excluded"] and r["witness"]["normal_returns_after"] == ["0x100b"]
    assert any("System V" in a for a in r["assumptions"])
    # The ranker puts the contradicted candidate below, whatever its prior.
    scores, summary = vrank.rank(task.as_item({"h0": 0.6, "h1": 0.9}), {"boundary.entry": 1, "boundary.extent": 1})
    assert scores["h1"][0] < 0 < scores["h0"][0]
    assert scores["h1"][1]["contradicted_by"][0]["property"] == "end"
    assert not summary["all_contradicted"]


def test_mid_epilogue_entry_returns_through_the_callers_slot(env):
    task = check(env, 0x100a, [0x100c])
    v, r = only(task, "h0", "boundary.entry")
    assert v == "FAIL" and r["conditional"] is True              # conditional on the entry contract
    assert r["witness"]["return"]["origin"] == "EntryMemory(SP0+0x8,64)"
    assert r["witness"]["replay"]["reproduced"] and "caller's slot" in r["witness"]["replay"]["meaning"]
    assert r["witness"]["fragment_of"]["entry"] == "0x1000"
    assert not [s for s in task.submissions if s[2]["check_id"] == "boundary.extent"]
    # conditional: reported, never moves the score
    scores, _ = vrank.rank(task.as_item({"h0": 0.7}), {"boundary.entry": 1, "boundary.extent": 1})
    assert scores["h0"][1]["contradicted_by"] == []


def test_cold_fragment_is_owned_by_its_parent_not_an_entry(env):
    task = check(env, 0x1200, [0x1213])
    assert only(task, "h0", "boundary.entry")[0] == "PASS"
    v, r = only(task, "h0", "boundary.extent")
    assert v == "PASS"
    assert r["coverage"]["fragments"] == [["0x1300", "0x1306"]] and "representation_limit" in r["coverage"]
    task = check(env, 0x1300, [0x1306])
    v, r = only(task, "h0", "boundary.entry")
    assert v == "FAIL" and r["conditional"] and r["witness"]["fragment_of"]["entry"] == "0x1200"
    assert r["witness"]["fragment_of"]["rsp"] == "SP0-0x28"


def test_leaf_tail_and_no_prologue_entries_are_accepted(env):
    assert only(check(env, 0x1400, [0x1404]), "h0", "boundary.extent")[0] == "PASS"
    v, r = only(check(env, 0x1500, [0x1509]), "h0", "boundary.entry")
    assert v == "PASS" and r["reason_code"] == "TAIL_TRANSFER"
    t = check(env, 0x1700, [0x170d])
    assert only(t, "h0", "boundary.entry")[0] == "PASS" and only(t, "h0", "boundary.extent")[0] == "PASS"


def test_unknown_stack_alias_keeps_uncertainty(env):
    v, r = only(check(env, 0x1600, [0x160c]), "h0", "boundary.entry")
    assert v == "ABSTAIN" and r["reason_code"] == "RETURN_ORIGIN_UNKNOWN" and r["effect"] == "none"
    # Before any frame address escapes, the same store cannot reach the frame:
    # the entry is accepted under that stated assumption.
    v, r = only(check(env, 0x1680, [0x1689]), "h0", "boundary.entry")
    assert v == "PASS" and any("escaped" in a for a in r["assumptions"])


def test_too_large_end_only_fails_on_a_foreign_entry(env):
    # padding after `ret` is fine; swallowing 0x1200 (which returns on its own) is not
    task = check(env, 0x1100, [0x1106, 0x1180, 0x1300])
    assert only(task, "h0", "boundary.extent")[0] == "PASS"
    assert only(task, "h1", "boundary.extent")[0] == "PASS"
    v, r = only(task, "h2", "boundary.extent")
    assert v == "FAIL" and r["reason_code"] == "CONTAINS_FOREIGN_ENTRY" and r["witness"]["foreign_entry"] == "0x1200"


def test_unreached_bytes_are_not_proof_of_a_large_end(env):
    # trailing zero fill -> PASS; a range reaching into code this entry never
    # executes, with no foreign entry proposed -> ABSTAIN, not FAIL
    task = check(env, 0x1400, [0x1404, 0x1450], entries={0x1400})
    assert only(task, "h0", "boundary.extent")[0] == "PASS"
    assert only(task, "h1", "boundary.extent")[0] == "PASS"     # zero bytes are padding
    task = check(env, 0x1000, [0x1104], entries={0x1000})
    v, r = only(task, "h0", "boundary.extent")
    assert v == "ABSTAIN" and r["reason_code"] == "UNOWNED_TAIL"


def test_every_candidate_contradicted_stays_visible(env):
    task = check(env, 0x1000, [0x1008, 0x100a])
    assert all(only(task, h, "boundary.extent")[0] == "FAIL" for h in ("h0", "h1"))
    scores, summary = vrank.rank(task.as_item({"h0": 0.5, "h1": 0.8}), {"boundary.extent": 1})
    assert summary["all_contradicted"] and all(s < 0 for s, _ in scores.values())
    assert scores["h1"][0] > scores["h0"][0]                     # order kept, nobody "verified"


def test_unsupported_isa_and_preflight_abstain_without_analysis():
    img, dec, run, _ = attach(_image(arch="arm"))
    rows = bv.check_item(img, dec, run, 0x1000, [("h0", 0x100c)])
    assert rows[0][1] == "ABSTAIN" and rows[0][2]["reason_code"] == "UNSUPPORTED_ISA"
    img, dec, run, _ = attach(_image())
    rows = bv.check_item(img, dec, run, 0x1000, [("h0", 0x100c)], profile="preflight")
    assert [r[2]["method"] for r in rows] == ["preflight"] and rows[0][1] == "ABSTAIN"


def test_alignment_fill_is_named_not_refuted_through_its_neighbour(env):
    task = check(env, 0x170d, [0x1712])
    v, r = only(task, "h0", "boundary.entry")
    assert v == "FAIL" and r["reason_code"] == "STARTS_WITH_PADDING" and r["conditional"] is True
    assert not [x for x in task.submissions if x[2]["check_id"] == "boundary.extent"]

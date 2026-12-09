"""Planning, ordering and refinement selection (planner.py), and binary
identification (binfmt.py). Pure functions: no orchestrator, no Redis."""
import struct

from xbin_orchestrator import binfmt, planner
from xbin_orchestrator.plugin_manifest import manifest_accepts, manifest_consumes

ARM_ELF = {"id": "b" * 64, "format": "elf", "arch": "arm", "bits": 32, "endian": "little"}
X86_PE = {"id": "c" * 64, "format": "pe", "arch": "x86_64", "bits": 64, "endian": "little"}


def spec(name, category, **kw):
    return planner.spec(name, category, **kw)


FLEET = [
    spec("bnd_a", "function_boundary"),
    spec("bnd_b", "function_boundary"),
    spec("bnd_check", "function_boundary", is_validator=True),
    spec("namer", "symbol_matching", consumes=["function_boundary"]),
    spec("eq_arm", "equation_recovery", accepts={"formats": ["elf"], "arches": ["arm"]}),
    spec("cfg_a", "cfg_generation"),
]


# ------------------------------------------------------------------ binfmt --
def _elf(machine, bits=32, endian="little"):
    e = "<" if endian == "little" else ">"
    return b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if endian == "little" else 2, 1]) + bytes(9) \
        + struct.pack(e + "HH", 2, machine) + bytes(40)


def test_identify_elf_pe_macho_raw():
    assert binfmt.identify_bytes(_elf(40)) == {"format": "elf", "arch": "arm", "bits": 32, "endian": "little"}
    assert binfmt.identify_bytes(_elf(62, 64))["arch"] == "x86_64"
    assert binfmt.identify_bytes(_elf(8, 32, "big")) == {"format": "elf", "arch": "mips", "bits": 32, "endian": "big"}
    pe = bytearray(0x100)
    pe[:2] = b"MZ"
    pe[0x3C:0x40] = struct.pack("<I", 0x80)
    pe[0x80:0x86] = b"PE\0\0" + struct.pack("<H", 0xAA64)
    assert binfmt.identify_bytes(bytes(pe)) == {"format": "pe", "arch": "aarch64", "bits": 64, "endian": "little"}
    assert binfmt.identify_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C))["arch"] == "aarch64"
    assert binfmt.identify_bytes(b"\x00\x20\x00\x20\x41\x01\x00\x08")["format"] == "raw"   # a flash image


# --------------------------------------------------------------- manifest --
def test_manifest_consumes_and_accepts():
    m = {"consumes": "function_boundary", "accepts": {"formats": ["ELF"], "arches": "arm"}}
    assert manifest_consumes(m) == ["function_boundary"]
    assert manifest_accepts(m) == {"formats": ["elf"], "arches": ["arm"]}
    assert manifest_accepts({}) == {"formats": [], "arches": []}


# --------------------------------------------------------------- planning --
def test_nothing_requested_plans_everything_that_applies():
    plan = planner.build_plan(ARM_ELF, [], FLEET)
    assert set(plan["categories"]) == {"function_boundary", "symbol_matching", "equation_recovery", "cfg_generation"}
    assert {k for k, st in plan["steps"].items() if st["state"] == "waiting"} == {
        "function_boundary/bnd_a", "function_boundary/bnd_b", "symbol_matching/namer",
        "equation_recovery/eq_arm", "cfg_generation/cfg_a"}
    assert plan["steps"]["function_boundary/bnd_check"]["state"] == "reactive"


def test_a_requested_category_pulls_in_what_its_tools_consume():
    plan = planner.build_plan(ARM_ELF, ["symbol_matching"], FLEET)
    assert plan["categories"] == {"symbol_matching": "requested",
                                  "function_boundary": "input of symbol_matching/namer"}
    assert "cfg_generation/cfg_a" not in plan["steps"]
    assert plan["steps"]["function_boundary/bnd_check"]["state"] == "reactive"   # verifies an input


def test_plugins_that_cannot_handle_the_binary_are_skipped_with_the_reason():
    plan = planner.build_plan(X86_PE, ["equation_recovery"], FLEET)
    st = plan["steps"]["equation_recovery/eq_arm"]
    assert st["state"] == "skipped" and "elf" in st["reason"] and "pe" in st["reason"]
    assert plan["unserved"] == {"equation_recovery": "no installed plugin handles this binary"}
    assert planner.build_plan(X86_PE, ["nonesuch"], FLEET)["unserved"] == {"nonesuch": "no installed plugin produces it"}


def test_an_undetermined_architecture_is_not_held_against_a_plugin():
    raw = {"id": "d", "format": "raw", "arch": "unknown"}
    assert planner.accepts(spec("x", "c", accepts={"arches": ["arm"]}), raw) == (True, None)
    assert planner.accepts(spec("x", "c", accepts={"formats": ["elf"]}), raw)[0] is False


# --------------------------------------------------------------- ordering --
def _finish(plan, *keys, state="done"):
    for k in keys:
        plan["steps"][k]["state"] = state


def test_consumers_run_after_every_producer_of_their_inputs():
    plan = planner.build_plan(ARM_ELF, ["symbol_matching"], FLEET)
    assert planner.runnable(plan) == ["function_boundary/bnd_a", "function_boundary/bnd_b"]
    _finish(plan, "function_boundary/bnd_a")
    plan["steps"]["function_boundary/bnd_b"]["state"] = "running"
    assert planner.runnable(plan) == []
    _finish(plan, "function_boundary/bnd_b", state="failed")      # a failure still lets them go on
    assert planner.runnable(plan) == ["symbol_matching/namer"]
    assert not planner.settled(plan)
    _finish(plan, "symbol_matching/namer")
    assert planner.settled(plan)


def test_a_dependency_cycle_is_released_rather_than_deadlocked():
    fleet = [spec("p", "cat_p", consumes=["cat_q"]), spec("q", "cat_q", consumes=["cat_p"])]
    plan = planner.build_plan(ARM_ELF, ["cat_p"], fleet)
    assert sorted(planner.runnable(plan)) == ["cat_p/p", "cat_q/q"]


def test_a_tool_that_consumes_its_own_category_does_not_wait_for_itself():
    plan = planner.build_plan(ARM_ELF, ["c"], [spec("self_ref", "c", consumes=["c"])])
    assert planner.runnable(plan) == ["c/self_ref"]


def test_a_late_joiner_reopens_the_category():
    plan = planner.build_plan(ARM_ELF, ["c"], [])
    assert plan["unserved"] == {"c": "no installed plugin produces it"}
    planner.add_step(plan, spec("late", "c"))
    assert plan["unserved"] == {} and planner.runnable(plan) == ["c/late"]


# -------------------------------------------------------------- refinement --
def _hyp(hid, producers, score=0.5):
    return {"id": hid, "producers": producers, "backend": producers[0], "score": score}


def test_needs_work_finds_disputed_failed_and_single_source_items():
    plan = planner.build_plan(ARM_ELF, ["function_boundary"], FLEET)
    _finish(plan, "function_boundary/bnd_a", "function_boundary/bnd_b")
    boards = {"function_boundary": {
        "0x10": {"status": "RESOLVED", "hypotheses": [_hyp("h1", ["bnd_a", "bnd_b"])]},          # corroborated
        "0x20": {"status": "RESOLVED", "hypotheses": [_hyp("h2", ["bnd_a"])]},                   # one tool only
        "0x30": {"status": "CONFLICTED", "hypotheses": [_hyp("h3", ["bnd_a"]), _hyp("h4", ["bnd_b"])]},
        "0x40": {"status": "RESOLVED", "hypotheses": [_hyp("h5", ["bnd_a", "bnd_b"])],
                 "verifications": [{"target_id": "h5", "verdict": "FAIL"}]},
    }}
    work = {w["item_key"]: w["reasons"] for w in planner.needs_work(plan, boards)}
    assert work == {"0x20": ["uncorroborated"], "0x30": ["conflicted"], "0x40": ["failed_verification"]}


def test_single_source_is_only_work_when_another_tool_of_the_category_ran():
    plan = planner.build_plan(ARM_ELF, ["function_boundary"], FLEET)
    _finish(plan, "function_boundary/bnd_a")
    _finish(plan, "function_boundary/bnd_b", state="failed")
    boards = {"function_boundary": {"0x20": {"status": "RESOLVED", "hypotheses": [_hyp("h2", ["bnd_a"])]}}}
    assert planner.needs_work(plan, boards) == []


def test_assign_asks_the_other_tools_and_never_asks_twice():
    plan = planner.build_plan(ARM_ELF, ["function_boundary"], FLEET)
    _finish(plan, "function_boundary/bnd_a", "function_boundary/bnd_b")
    work = [{"category": "function_boundary", "item_key": "0x20", "reasons": ["uncorroborated"], "producers": ["bnd_a"]},
            {"category": "function_boundary", "item_key": "0x30", "reasons": ["conflicted"], "producers": ["bnd_a"]}]
    first = planner.assign(plan, work)
    assert {k: [i["item_key"] for i in v] for k, v in first.items()} == {
        "function_boundary/bnd_a": ["0x30"], "function_boundary/bnd_b": ["0x20", "0x30"]}
    assert planner.assign(plan, work) == {}                        # the same questions are not asked again
    plan["steps"]["function_boundary/bnd_b"]["refines"] = False
    plan["asked"] = []
    assert list(planner.assign(plan, work)) == ["function_boundary/bnd_a"]   # a tool without on_refine is left out


def test_assign_caps_each_batch():
    plan = planner.build_plan(ARM_ELF, ["function_boundary"], FLEET)
    _finish(plan, "function_boundary/bnd_a", "function_boundary/bnd_b")
    work = [{"category": "function_boundary", "item_key": hex(i), "reasons": ["conflicted"], "producers": ["bnd_a"]}
            for i in range(10)]
    assert all(len(v) == 3 for v in planner.assign(plan, work, max_items=3).values())

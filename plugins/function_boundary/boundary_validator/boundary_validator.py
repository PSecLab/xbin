"""Function-boundary verifier: Function Interface Analysis on the original
bytes (x86-64 System V).

For each item (a proposed entry) it follows the original instructions from
the entry under the ordinary call contract (``vfia``) and submits, for every
candidate ``end``:

``boundary.entry`` (subclaim: an ordinary-call entry)
    PASS when a path returns through the entry return address ``RA0`` with
    ``rsp = SP0+8`` and the callee-saved registers restored, or hands an
    intact frame to another function (a tail transfer). FAIL -- *conditional*
    on the entry contract, as a different origin is an interface conflict
    rather than a proof of unreachability -- when every return goes through
    another slot (``pop rbx; ret`` entered on its own returns through
    ``EntryMemory(SP0+8)``); a concrete local replay with distinct sentinel
    return addresses is attached as the witness. Unknown origins abstain.

``boundary.extent`` (claim: ``end``), only from an entry with a normal-return
witness
    FAIL when code this invocation owns -- reached through its own live frame,
    on a path that returns normally -- continues across ``end`` (an
    instruction straddles it, or the body continues at/after it), or when
    ``[.., end)`` contains another supported entry this invocation never
    reaches. PASS when ``end`` closes the owned contiguous body (trailing
    padding allowed) and the analysis covered every path. Unreached bytes
    before ``end`` are *not* proof of a too-large end: that abstains.

Non-contiguous fragments (cold paths) cannot be represented by one interval;
they are reported in every receipt's coverage, never used to move ``end``.
"""
import time

import xbin

from vcheck import Neighbourhood, open_binary
from vfia import ABI, Analyzer
from vreceipt import Budget, Clock, abstain, receipt

CATEGORY = "function_boundary"
VERSION = "1"
LIMITS = {"preflight": None, "best_effort": (2_000, 128 * 8), "extended": (20_000, 4_096)}
RA_A, RA_B = 0, 1                   # sentinel indices for the replay
_PADDING = ("nop", "int3", "endbr64", "ud2")


def check_item(img, dec, run, start, candidates, entries=(), profile="best_effort", seconds=5.0, deadline=None,
               fia_cache=None):
    """``candidates``: ``[(hypothesis_id, end)]``. Returns
    ``[(hypothesis_id, verdict, receipt)]``."""
    out = []
    clock = Clock()
    entries = set(entries) | {start}
    ends = [e for _, e in candidates]
    if img.arch != "x86_64" or dec is None:
        r = abstain("boundary.entry", VERSION, "ordinary-call entry", "UNSUPPORTED_ISA",
                    f"function interface analysis supports x86-64 System V only (this binary: {img.arch})",
                    scope="subclaim", provenance={"image": img.context()})
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    limits = LIMITS.get(profile, LIMITS["best_effort"])
    if limits is None or not img.is_executable(start) or dec.decode(start) is None:
        ok = img.is_executable(start) and dec.decode(start) is not None
        r = receipt("boundary.entry.preflight", VERSION, "entry decodes in executable code", "preflight",
                    "none" if ok else "contradiction",
                    f"{start:#x} {'decodes' if ok else 'does not decode'} in an executable segment",
                    "PREFLIGHT_OK" if ok else "ENTRY_NOT_CODE", scope="subclaim",
                    provenance={"image": img.context()})
        return [(hid, "ABSTAIN" if ok else "FAIL", r) for hid, _ in candidates]
    first = dec.decode(start)
    if _is_fill(first):
        return [(hid, "FAIL", _padding_entry(img, dec, start, entries, clock)) for hid, _ in candidates]
    budget = Budget.for_check(seconds, deadline)
    an = Analyzer(dec, max_steps=limits[0], max_states=limits[1])
    region = (start, max(ends + [start + 1]))
    res = an.run(start, budget, entries=entries, region=region)
    prov = {"image": img.context(), "decoder": dec.version, "analysis": "function interface analysis v1"}
    coverage = {"instructions": res.steps, "owned": len(res.owned), "returns": len(res.returns),
                "tail_transfers": len(res.tails), "unresolved": res.unresolved[:8], "truncated": res.truncated,
                "complete": res.complete}
    assumptions = sorted(res.assumptions)
    entry_receipt, entry_verdict, entry_ok = _entry(img, dec, run, start, res, entries, an, fia_cache, prov,
                                                    coverage, assumptions, budget)
    entry_receipt["cost"] = clock.cost(res.truncated or "completed", instructions=res.steps)
    for hid, _ in candidates:
        out.append((hid, entry_verdict, entry_receipt))
    if not entry_ok:
        return out
    body_end, fragments = _owned_body(dec, res, start)
    coverage = dict(coverage, owned_body=[hex(start), hex(body_end)],
                    fragments=[[hex(a), hex(b)] for a, b in fragments][:8])
    if fragments:
        coverage["representation_limit"] = ("this function owns code outside its contiguous body; one "
                                            "[start, end) interval cannot hold those fragments")
    for hid, end in candidates:
        verdict, r = _extent(img, dec, an, res, start, end, body_end, entries, fia_cache, budget, prov, coverage,
                             assumptions)
        r["cost"] = clock.cost(res.truncated or "completed", instructions=res.steps)
        out.append((hid, verdict, r))
    return out


# ------------------------------------------------------------------ entry --
def _is_fill(insn):
    return insn is not None and (insn.mnemonic.startswith("nop") or insn.mnemonic in ("int3", "xchg") and
                                 (insn.mnemonic == "int3" or insn.op_str in ("ax, ax", "eax, eax")))


def _padding_entry(img, dec, start, entries, clock):
    va, n = start, 0
    while n < 64:
        insn = dec.decode(va)
        if not _is_fill(insn):
            break
        va, n = insn.next, n + 1
    nxt = dec.decode(va)
    after = f"`{nxt.text()}`" if nxt else f"{va:#x}"
    owner = " (another proposed entry)" if va in entries else ""
    r = receipt("boundary.entry", VERSION, "ordinary-call entry", "decode", "contradiction",
                f"{start:#x} begins with {n} alignment-fill instruction(s) ({va - start} bytes) before {after}{owner}: "
                "fill between functions, not a function entry", "STARTS_WITH_PADDING", scope="subclaim",
                locator={"entry": hex(start)}, conditional=True,
                assumptions=["compiled functions do not begin with alignment fill; patchable-entry (ftrace, "
                             "hot-patch) nops would be an exception"],
                witness={"fill": [hex(start), hex(va)], "next": after, "next_is_proposed_entry": bool(owner)},
                provenance={"image": img.context(), "decoder": dec.version}, inputs={"entry": start, "image": img.digest})
    r["cost"] = clock.cost()
    return r


def _entry(img, dec, run, start, res, entries, an, cache, prov, coverage, assumptions, budget):
    normal = res.normal_returns()
    bad = res.bad_returns()
    violated = [r for r in normal if any(v.startswith("holds") for v in r["callee_saved"].values())]
    common = dict(scope="subclaim", locator={"entry": hex(start)}, provenance=prov, coverage=coverage,
                  assumptions=assumptions, inputs={"entry": start, "image": img.digest})
    if normal and not violated:
        w = normal[0]
        return receipt("boundary.entry", VERSION, "ordinary-call entry", "abstract_interpretation", "support",
                       f"from {start:#x}, the path to `ret` at {w['pc']} returns through RA0 with rsp=SP0+8 and "
                       f"rbx, rbp, r12-r15 restored", "NORMAL_RETURN", witness={"return": w}, **common), "PASS", True
    if normal and violated:
        w = violated[0]
        return abstain("boundary.entry", VERSION, "ordinary-call entry", "CALLEE_SAVED_NOT_RESTORED",
                       f"`ret` at {w['pc']} returns through RA0 but does not restore "
                       + ", ".join(f"{k} ({v})" for k, v in w["callee_saved"].items() if v.startswith("holds")),
                       method="abstract_interpretation", witness={"return": w}, **common), "ABSTAIN", False
    if res.tails and not bad and not res.returns:
        t = res.tails[0]
        return receipt("boundary.entry", VERSION, "ordinary-call entry", "abstract_interpretation", "support",
                       f"from {start:#x}, `jmp {t['target']}` at {t['pc']} hands on the intact frame (rsp=SP0, RA0 "
                       "in its slot, callee-saved restored): a tail transfer", "TAIL_TRANSFER",
                       witness={"tail": t}, **common), "PASS", True
    grounded_bad = [r for r in bad if not r["via_call"] and r["basis"] in ("entry", "direct")]
    if bad and not grounded_bad:
        w = bad[0]
        return abstain("boundary.entry", VERSION, "ordinary-call entry", "BAD_RETURN_AFTER_UNRESOLVED_CALL",
                       f"`ret` at {w['pc']} returns through {w['origin']}, but only on paths through a call "
                       "continuation or a released-frame jump: the call may not return there",
                       method="abstract_interpretation", witness={"return": w}, **common), "ABSTAIN", False
    if grounded_bad:
        w = grounded_bad[0]
        replay = _replay(run, start)
        owner = _fragment_owner(dec, an, start, entries, cache, budget)
        witness = {"return": w, "replay": replay}
        if owner:
            witness["fragment_of"] = owner
        if w["joined"] and not (replay and replay.get("reproduced")):
            return abstain("boundary.entry", VERSION, "ordinary-call entry", "JOINED_PATH_ONLY",
                           f"`ret` at {w['pc']} returns through {w['origin']}, but only on a joined state, "
                           "which is not a concrete path", method="abstract_interpretation", witness=witness,
                           **common), "ABSTAIN", False
        summary = (f"entered at {start:#x} under the ordinary call contract, `ret` at {w['pc']} returns through "
                   f"{w['origin']} (rsp={w['rsp']}), not the entry return address RA0")
        if replay and replay.get("reproduced"):
            summary += f"; a local replay returned to {replay['returned_to']} ({replay['meaning']})"
        if owner:
            summary += f"; it is owned by the invocation of {owner['entry']} (frame {owner['rsp']})"
        return receipt("boundary.entry", VERSION, "ordinary-call entry", "abstract_interpretation", "contradiction",
                       summary, "RETURN_ORIGIN_NOT_RA0", witness=witness, conditional=True,
                       origin="synthetic_entry", **common), "FAIL", False
    reason = "FIA_TRUNCATED" if res.truncated else "FIA_UNRESOLVED" if res.unresolved else "FIA_NO_RETURN"
    detail = res.truncated or (res.unresolved[0]["reason"] if res.unresolved else
                               "no path returned or tail-transferred")
    if res.returns:
        reason, detail = "RETURN_ORIGIN_UNKNOWN", (f"`ret` at {res.returns[0]['pc']} returns through an unknown "
                                                   "value (an untracked store may have hit the frame)")
    return abstain("boundary.entry", VERSION, "ordinary-call entry", reason, f"from {start:#x}: {detail}",
                   method="abstract_interpretation", **common), "ABSTAIN", False


def _replay(run, start):
    """Run the original code from ``start`` with a concrete ordinary-call
    frame: ``[SP0] = A``, ``[SP0+8] = B`` (distinct, mapped sentinels)."""
    if run is None:
        return None
    a, b = run.sentinel(RA_A), run.sentinel(RA_B)
    sp = run.stack_top - 8
    regs = {r: 0x5A5A_0000_0000 + i for i, r in enumerate(
        ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"))}
    regs["rsp"] = sp
    try:
        r = run.run(start, regs=regs, memory=[(sp, a.to_bytes(8, "little")), (sp + 8, b.to_bytes(8, "little"))],
                    stop_pcs={a, b}, max_insns=20_000)
    except Exception as e:                       # the runner itself failed: say so, no witness
        return {"reproduced": False, "error": str(e)}
    out = {"sp0": hex(sp), "ra0": hex(a), "caller_slot": hex(b), "stop": r.stop_reason,
           "executed": r.executed, "origin": "synthetic_entry"}
    if r.stop_reason == "stop_pc":
        out["returned_to"] = hex(r.stop_pc)
        out["rsp_after"] = f"SP0{r.regs['rsp'] - sp:+#x}"
        out["reproduced"] = r.stop_pc == b
        out["meaning"] = "the caller's slot [SP0+8], not RA0" if r.stop_pc == b else "RA0"
    else:
        out["reproduced"] = False
    return out


def _fragment_owner(dec, an, start, entries, cache, budget):
    """Is ``start`` owned (with a live frame) by a nearby proposed entry?"""
    for e in sorted((e for e in entries if e < start and start - e < 0x10000), reverse=True)[:3]:
        res = _fia(an, e, entries, cache, budget)
        if res and res.grounded(start) and res.normal_returns():
            o = res.owned[start]
            return {"entry": hex(e), "rsp": o.get("rsp"), "basis": o.get("basis")}
    return None


def _fia(an, entry, entries, cache, budget):
    if cache is not None and entry in cache:
        return cache[entry]
    res = an.run(entry, budget, entries=entries, region=(entry, entry + 0x10000))
    if cache is not None:
        cache[entry] = res
    return res


# ----------------------------------------------------------------- extent --
def _owned_body(dec, res, start):
    """The contiguous owned body ``[start, body_end)`` (padding gaps of up to
    64 bytes allowed) and the owned fragments outside it."""
    spans = sorted((pc, pc + o["size"]) for pc, o in res.owned.items() if res.grounded(pc) and "size" in o)
    end = start
    fragments = []
    for a, b in spans:
        if b <= end:
            continue
        if a <= end or (a - end <= 64 and _padding(dec, end, a)):
            end = max(end, b)
        elif a > end:
            if fragments and a <= fragments[-1][1]:
                fragments[-1][1] = max(fragments[-1][1], b)
            else:
                fragments.append([a, b])
    return end, [(a, b) for a, b in fragments if a >= end]


def _padding(dec, a, b):
    if a == b:
        return True
    raw = dec.image.try_read(a, b - a)
    if raw is not None and not raw.strip(b"\x00\x90\xcc"):
        return True                      # zero, nop or int3 fill
    va = a
    while va < b:
        insn = dec.decode(va)
        if insn is None:
            return False
        if insn.mnemonic not in _PADDING and not insn.mnemonic.startswith("nop") and insn.bytes.strip(b"\0"):
            return False
        va = insn.next
    return va == b


def _incoming(dec, res, target):
    for pc, o in sorted(res.owned.items()):
        if not res.grounded(pc) or "size" not in o:
            continue
        insn = dec.decode(pc)
        if insn is None:
            continue
        falls = insn.next == target and not insn.is_ret() and insn.mnemonic != "jmp"
        if falls or insn.direct_target() == target:
            return {"pc": hex(pc), "insn": insn.text(), "edge": "fallthrough" if falls else "jump"}
    return None


def _extent(img, dec, an, res, start, end, body_end, entries, cache, budget, prov, coverage, assumptions):
    common = dict(scope="claim", locator={"entry": hex(start), "end": hex(end)}, provenance=prov,
                  coverage=coverage, assumptions=assumptions, inputs={"entry": start, "end": end, "image": img.digest})
    grounded = sorted((pc, o["size"]) for pc, o in res.owned.items() if res.grounded(pc) and "size" in o)
    returns = [r["pc"] for r in res.normal_returns()]
    straddle = [(pc, sz) for pc, sz in grounded if pc < end < pc + sz]
    if straddle:
        pc, sz = straddle[0]
        return "FAIL", receipt("boundary.extent", VERSION, "end", "abstract_interpretation", "contradiction",
                               f"end {end:#x} splits `{dec.decode(pc).text()}` ({sz} bytes), an instruction this "
                               "invocation executes", "END_SPLITS_INSTRUCTION",
                               witness={"instruction": dec.decode(pc).text(), "rsp": res.owned[pc].get("rsp"),
                                        "normal_returns": returns}, **common)
    beyond = [pc for pc, _ in grounded if end <= pc < body_end]
    if beyond:
        first = beyond[0]
        o = res.owned[first]
        came = _incoming(dec, res, first)
        later = [r for r in returns if int(r, 16) >= first]
        summary = (f"`{dec.decode(first).text()}` lies past end {end:#x} but is executed by this invocation with its "
                   f"live frame (rsp={o.get('rsp')})")
        if came:
            summary += f", reached by {came['edge']} from `{came['insn']}`"
        if later:
            summary += f", on a path that returns through RA0 at {later[0]}"
        return "FAIL", receipt("boundary.extent", VERSION, "end", "abstract_interpretation", "contradiction", summary,
                               "OWNED_CODE_PAST_END",
                               witness={"first_excluded": dec.decode(first).text(), "frame": o.get("rsp"),
                                        "incoming": came, "normal_returns_after": later, "owned_body_end": hex(body_end)},
                               **common)
    if end == body_end or (end > body_end and _padding(dec, body_end, end)):
        if not res.complete:
            return "ABSTAIN", abstain("boundary.extent", VERSION, "end", "FIA_INCOMPLETE",
                                      f"end {end:#x} closes everything reached so far, but "
                                      f"{res.truncated or res.unresolved[0]['reason']}: unexplored paths may own more",
                                      method="abstract_interpretation", **common)
        tail = "" if end == body_end else f" (plus padding {body_end:#x}-{end:#x})"
        return "PASS", receipt("boundary.extent", VERSION, "end", "abstract_interpretation", "support",
                               f"end {end:#x} closes the contiguous code this invocation owns{tail}; every path "
                               "was followed and none continues past it", "END_CLOSES_OWNED_BODY",
                               witness={"owned_body": [hex(start), hex(body_end)], "normal_returns": returns},
                               **common)
    if res.complete:
        for e in sorted(x for x in entries if body_end <= x < end and x != start):
            if e in res.owned or _is_fill(dec.decode(e)):
                continue
            other = _fia(an, e, entries, cache, budget)
            if other is not None and other.normal_returns():
                w = other.normal_returns()[0]
                return "FAIL", receipt(
                    "boundary.extent", VERSION, "end", "abstract_interpretation", "contradiction",
                    f"[{start:#x}, {end:#x}) contains {e:#x}, an entry that returns normally on its own (`ret` at "
                    f"{w['pc']} through RA0) and that this invocation never reaches", "CONTAINS_FOREIGN_ENTRY",
                    witness={"foreign_entry": hex(e), "its_return": w, "owned_body_end": hex(body_end)},
                    **dict(common, assumptions=assumptions + [
                        "a function's single interval does not contain another function's entry that it never "
                        "reaches"]))
    return "ABSTAIN", abstain("boundary.extent", VERSION, "end", "UNOWNED_TAIL",
                              f"[{body_end:#x}, {end:#x}) is not reached from {start:#x}; unreached bytes do not "
                              "prove the end too large (dead code, unresolved paths)", method="abstract_interpretation",
                              **common)


# ------------------------------------------------------------------ plugin --
@xbin.plugin(
    name="boundary_validator",
    category=CATEGORY,
    display_name="Boundary Validator",
    description="Checks proposed function entries and ends against the original code: return origins, "
                "frame ownership and extents (x86-64 System V).",
    is_validator=True,
)
class BoundaryValidator:
    def __init__(self):
        self.near = Neighbourhood()
        self.fia_cache = {}

    def on_verify(self, task):
        img, dec, run, problem = open_binary(task.binary_id, task.binary_path)
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        if img is None:
            r = abstain("boundary.entry", VERSION, "ordinary-call entry", problem[0], problem[1], scope="subclaim")
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        start = int(task.item_key, 16)
        candidates = []
        for h in hyps:
            data = h.get("data") or {}
            end = data.get("end")
            end = int(end, 16) if isinstance(end, str) else (start + int(data.get("size", 0)))
            candidates.append((h["id"], end))
        items = self.near.items(xbin, CATEGORY, task.binary_id)
        entries = set()
        for k in items:
            try:
                entries.add(int(k, 16))
            except ValueError:
                pass
        cache = self.fia_cache.setdefault(task.binary_id, {})
        if len(self.fia_cache) > 2:
            self.fia_cache.pop(next(k for k in self.fia_cache if k != task.binary_id))
        for hid, verdict, r in check_item(img, dec, run, start, candidates, entries,
                                          profile=task.profile.get("profile", "best_effort"),
                                          seconds=task.check_seconds, deadline=task.deadline, fia_cache=cache):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

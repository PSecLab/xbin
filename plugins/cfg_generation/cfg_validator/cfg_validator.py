"""Control-flow-graph verifier: the transfers the original instructions make.

For each candidate graph it decodes every block reachable from the entry, from
the block's address to its terminator (stopping where another claimed block
begins), and derives the transfers the machine code requires:

* a direct ``jmp X`` requires the edge to ``X``; a conditional jump requires
  both its target and its fall-through; straight-line code running into the
  next claimed block requires that edge;
* a ``call`` continues to the next instruction only when the callee is shown
  to return normally (``vfia``: a return through RA0); an unknown callee
  makes that continuation undecided, never required;
* ``ret``, traps and indirect jumps require nothing here (indirect targets
  are ``indirect_branch``'s question).

``cfg.direct_transfers`` (claim: the control flow)
    FAIL when a required transfer is absent: the source block and its target
    map unambiguously and the edge is missing (projection NO). The witness
    is the decoded instruction; for a ``cmp reg, imm; jcc`` pair a local
    experiment (the comparison run with ``imm`` and ``imm+1``, forced at the
    compare, so conditional) shows both successors.
    PASS when every required transfer of every reachable claimed block is
    represented and none was undecided.
    ABSTAIN when a target falls inside another claimed block (a split the
    candidate did not make: representation ambiguous), when bytes do not
    decode, or for an unsupported ISA.

Representation differences never refute: a block declared to overlap the
next one (angr) is decoded to its own terminator, a ``jmp`` that hands the
intact frame to code outside the function is a tail transfer, not an edge,
and linker stubs (``.plt*``) ABSTAIN (``LINKER_STUB``). A "function" whose
entry is alignment fill FAILs only conditionally (``STARTS_WITH_PADDING``).

Extra edges are never refuted: an unobserved edge is not a false one.
"""
import xbin

from vcheck import open_binary
from vfia import Analyzer
from vreceipt import Budget, Clock, abstain, receipt

CATEGORY = "cfg_generation"
VERSION = "1"
CHECK = "cfg.direct_transfers"
PROP = "every direct transfer of the claimed blocks is represented"
_STOP = ("hlt", "ud2", "int3")


def _int(v):
    return v if isinstance(v, int) else int(str(v), 16)


class _Returns:
    """Does a callee return normally? (cached per binary)"""

    def __init__(self, dec, budget):
        self.dec, self.budget, self.cache = dec, budget, {}

    def __call__(self, target):
        if target not in self.cache:
            res = Analyzer(self.dec, max_steps=2_000).run(target, self.budget, region=(target, target + 0x10000))
            self.cache[target] = bool(res.normal_returns())
        return self.cache[target]


def _block(dec, start, node_starts, size=None, limit=512):
    """Decode from ``start`` until a terminator or the next claimed block.
    A declared size is only a hint, except that a block declared to end right
    after a ``call`` claims the call ends it, and a block declared to run past
    the next claimed start overlaps it (angr keeps such blocks; the flow is the
    same) and is decoded to its own terminator. Returns ``(instructions,
    terminator|None, end)``."""
    out, va = [], start
    while len(out) < limit:
        insn = dec.decode(va)
        if insn is None:
            return out, None, va
        out.append(insn)
        if insn.is_ret() or insn.is_jump() or insn.mnemonic in _STOP:
            return out, insn, insn.next
        va = insn.next
        overlaps = size and va < start + size
        if (va in node_starts and not overlaps) or (insn.is_call() and size and va == start + size):
            return out, None, va
    return out, None, va


def check_graph(img, dec, run, entry, candidates, seconds=5.0, deadline=None, profile="best_effort"):
    """``candidates``: ``[(hypothesis_id, data)]`` with the standard ``nodes``
    and ``edges``. Returns ``[(hypothesis_id, verdict, receipt)]``."""
    clock = Clock()
    prov = {"image": img.context()}
    if img.arch not in ("x86_64", "x86") or dec is None:
        r = abstain(CHECK, VERSION, PROP, "UNSUPPORTED_ISA", f"transfer decoding supports x86 only ({img.arch})",
                    provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    if profile == "preflight":
        ok = dec.decode(entry) is not None
        r = receipt(f"{CHECK}.preflight", VERSION, "the entry block decodes", "preflight", "none",
                    f"{entry:#x} {'decodes' if ok else 'does not decode'}", "PREFLIGHT_OK" if ok else "ENTRY_NOT_CODE",
                    provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    section = img.section_of(entry) or ""
    if section.startswith(".plt"):
        r = abstain(CHECK, VERSION, PROP, "LINKER_STUB", f"{entry:#x} is a linker stub in `{section}`: its jumps "
                    "to the resolver are not a compiled function's control flow", method="decode", provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    first = dec.decode(entry)
    fill = first is None or first.mnemonic.startswith("nop") or first.mnemonic == "int3" or \
        img.try_read(entry, 2) == b"\0\0"
    budget = Budget.for_check(seconds, deadline)
    returns = _Returns(dec, budget)
    # Unconditional jumps that hand on the intact frame to code outside this
    # function are tail transfers: control leaves the function, not an edge.
    fia = Analyzer(dec, max_steps=2_000).run(entry, budget, region=(entry, entry + 0x10000))
    tails = {int(t["pc"], 16): t["target"] for t in fia.tails}
    prov = dict(prov, decoder=dec.version)
    out = []
    for hid, data in candidates:
        nodes = {_int(n["id"]): n for n in (data or {}).get("nodes") or []}
        edges = {(_int(e["source"]), _int(e["target"])) for e in (data or {}).get("edges") or []}
        succ = {}
        for s, t in edges:
            succ.setdefault(s, set()).add(t)
        reach, work = set(), [entry]
        while work:
            n = work.pop()
            if n in reach or n not in nodes:
                continue
            reach.add(n)
            work.extend(succ.get(n, ()))
        starts = set(nodes)
        extents = {}
        missing, undecided, checked, tail_calls = [], [], 0, []
        for n in sorted(reach):
            insns, term, end = _block(dec, n, starts, nodes[n].get("size"))
            extents[n] = end
            if not insns:
                undecided.append({"block": hex(n), "reason": "does not decode"})
                continue
            required = []
            last = insns[-1]
            if term is None and last.is_call() and last.next == end:
                t = last.direct_target()
                if t is not None and returns(t):
                    required.append((end, "call-continuation", last, f"the callee {t:#x} returns normally"))
                else:
                    undecided.append({"block": hex(n), "reason": f"`{last.text()}`: the callee is not shown to return"})
            elif term is None and end in starts:
                required.append((end, "fallthrough", last, "straight-line code runs into the next block"))
            elif term is None:
                undecided.append({"block": hex(n), "reason": f"decoding stopped at {end:#x}"})
            elif term.is_jump():
                t = term.direct_target()
                if t is not None and not term.is_cond_jump() and term.address in tails and t not in nodes:
                    tail_calls.append({"block": hex(n), "instruction": term.text(), "to": hex(t)})
                elif t is not None:
                    required.append((t, "jump", term, "direct target"))
                if term.is_cond_jump():
                    required.append((term.next, "fallthrough", term, "not-taken path"))
            checked += 1
            for target, kind, insn, why in required:
                if (n, target) in edges:
                    continue
                inside = [m for m in nodes if m < target < extents.get(m, m) and m != n]
                if target not in nodes and inside:
                    undecided.append({"block": hex(n), "reason": f"{target:#x} lies inside claimed block {inside[0]:#x}"})
                    continue
                missing.append({"block": hex(n), "instruction": insn.text(), "bytes": insn.bytes.hex(),
                                "requires": hex(target), "kind": kind, "why": why,
                                "target_is_block": target in nodes})
        coverage = {"reachable_blocks": len(reach), "blocks_decoded": checked, "undecided": undecided[:8],
                    "tail_transfers": tail_calls[:8],
                    "claimed_blocks": len(nodes), "claimed_edges": len(edges)}
        common = dict(provenance=prov, coverage=coverage, inputs={"entry": entry, "graph": sorted(edges),
                                                                  "image": img.digest})
        if missing:
            m = missing[0]
            witness = {"missing": missing[:8]}
            exp = _experiment(run, dec, m) if run is not None else None
            if exp:
                witness["local_experiment"] = exp
            r = receipt(CHECK, VERSION, PROP, "decode", "contradiction",
                        f"block {m['block']} ends in `{m['instruction']}`, which transfers to {m['requires']} "
                        f"({m['kind']}: {m['why']}); this graph has no such edge"
                        + (f" ({len(missing)} transfers missing)" if len(missing) > 1 else "")
                        + ("; the claimed function starts with alignment fill, so this is conditional" if fill
                           else ""),
                        "STARTS_WITH_PADDING" if fill else "REQUIRED_TRANSFER_MISSING", witness=witness,
                        conditional=fill,
                        assumptions=["the graph's blocks are reachable, as it claims",
                                     "a call continues only when its callee returns normally (x86-64 System V)"]
                        + (["fill bytes at a claimed entry are executed"] if fill else []),
                        **common)
            out.append((hid, "FAIL", r))
        elif undecided:
            out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "TRANSFER_UNDECIDED",
                                                f"every decided transfer is represented, but {len(undecided)} could "
                                                f"not be decided ({undecided[0]['reason']})", method="decode",
                                                **common)))
        else:
            out.append((hid, "PASS", receipt(CHECK, VERSION, PROP, "decode", "support",
                                             f"every direct transfer of the {len(reach)} reachable blocks is an edge "
                                             "of this graph", "ALL_DIRECT_TRANSFERS_REPRESENTED", **common)))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


def _experiment(run, dec, missing):
    """For ``cmp reg, imm; jcc`` run the comparison and the branch with
    ``imm`` and ``imm+1`` (forced at the compare): which successor each takes."""
    if missing["kind"] not in ("jump", "fallthrough"):
        return None
    jcc_pc = int(missing["instruction"].split(":")[0], 16)
    jcc = dec.decode(jcc_pc)
    if jcc is None or not jcc.is_cond_jump():
        return None
    cmp, va = None, int(missing["block"], 16)          # decode forward: x86 cannot be decoded backwards
    while va < jcc_pc:
        insn = dec.decode(va)
        if insn is None:
            return None
        cmp, va = insn, insn.next
    if cmp is None or va != jcc_pc:
        return None
    if cmp.mnemonic != "cmp" or len(cmp.ops) != 2 or cmp.ops[0].kind != "reg" or cmp.ops[1].kind != "imm":
        return None
    reg, imm = cmp.ops[0].reg, cmp.ops[1].imm & ((1 << cmp.ops[0].width) - 1)
    stops = {jcc.direct_target(), jcc.next}
    seen = []
    for value in (imm, imm + 1):
        try:
            r = run.run(cmp.address, regs={reg: value}, stop_pcs=stops, max_insns=8)
        except Exception:
            return None
        seen.append({reg: hex(value), "successor": hex(r.stop_pc) if r.stop_reason == "stop_pc" else r.stop_reason})
    return {"origin": "forced", "conditional": True, "at": cmp.text(), "branch": jcc.text(), "cases": seen}


@xbin.plugin(
    name="cfg_validator",
    category=CATEGORY,
    display_name="CFG Validator",
    description="Checks each proposed control-flow graph against the transfers its blocks' original "
                "instructions make (x86).",
    is_validator=True,
)
class CfgValidator:
    def on_verify(self, task):
        img, dec, run, problem = open_binary(task.binary_id, task.binary_path)
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        if img is None:
            r = abstain(CHECK, VERSION, PROP, problem[0], problem[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        rows = check_graph(img, dec, run, int(task.item_key, 16), [(h["id"], h.get("data")) for h in hyps],
                           seconds=task.check_seconds, deadline=task.deadline,
                           profile=task.profile.get("profile", "best_effort"))
        for hid, verdict, r in rows:
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

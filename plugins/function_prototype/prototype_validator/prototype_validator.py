"""Function-prototype verifier: the interface the original code uses
(x86-64 System V).

Callee side -- over the local graph from the entry (direct transfers, calls
continuing), a register is *used* when some path reads it before writing it.
Pushes (alignment and saves), zeroing idioms (``xor r,r``) and anything after
a call (which clobbers argument registers) do not count:

* integer argument registers ``rdi, rsi, rdx, rcx, r8, r9`` and vector
  registers ``xmm0-7`` used at entry give a lower bound on how many
  integer/pointer and floating parameters the function takes;
* ``al`` used at entry is the System V variadic convention (the count of
  vector registers holding variable arguments).

Caller side -- a direct call site that reads ``rax``/``eax``/``al`` right after
the call, before writing it, uses a return value. Sites come from a scan for
``E8 rel32`` landing on the function, confirmed by decoding; a ``void``
candidate is refuted outright only by two or more such sites (one is a
conditional FAIL).

``prototype.shape`` (claim: arity and variadic)
    FAIL when the candidate's parameters cannot hold the argument registers
    the function reads (e.g. it reads ``rdx`` -- a third integer argument --
    and the candidate declares two), or when the function reads ``al`` and
    the candidate is not variadic. Witness: the reading instruction and the
    path's start. PASS when its parameters cover every argument register read.
    ABSTAIN for aggregate (by-value struct) parameters, whose register
    classification needs layouts, or when the function looks variadic and
    its register reads say nothing about the fixed arity.

``prototype.return_used`` (field: ``return_type``)
    FAIL when the candidate says ``void`` and a caller uses ``rax`` after the
    call. PASS when a non-void candidate's value is used.

The ELF entry point (``_start``) is entered by the loader, not called:
ABSTAIN ``PROCESS_ENTRY``; an entry that is alignment fill: ABSTAIN
``STARTS_WITH_PADDING``. Multi-byte ``nop``s read nothing.

Reading fewer registers is not evidence of fewer parameters (an unused
parameter is never read), so no upper bound is refuted.
"""
import xbin

from vcheck import open_binary
from vreceipt import Clock, abstain, receipt
import vtable

CATEGORY = "function_prototype"
VERSION = "1"
SHAPE, RET = "prototype.shape", "prototype.return_used"
INT_ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
FLOAT_ARGS = tuple(f"xmm{i}" for i in range(8))
CALL_CLOBBERS = set(INT_ARGS) | set(FLOAT_ARGS) | {"rax", "r10", "r11"} | {f"xmm{i}" for i in range(8, 16)}
TRACKED = set(INT_ARGS) | set(FLOAT_ARGS) | {"rax"}
_ZEROING = ("xor", "sub", "pxor", "xorps", "xorpd", "vpxor", "vxorps", "vxorpd", "sbb")
ABI = "x86-64 System V: integer arguments in rdi, rsi, rdx, rcx, r8, r9; floating in xmm0-7; al = vector count " \
      "for variadic calls"


def _reads(insn):
    # push saves or aligns; a multi-byte nop names registers only as its
    # address form (`nop dword ptr [rax]`) and reads nothing
    if insn.mnemonic == "push" or insn.mnemonic.startswith(("nop", "endbr")):
        return set()
    regs = {r for r in insn.regs_read if r in TRACKED}
    if insn.mnemonic in _ZEROING and len(insn.ops) == 2 and insn.ops[0].kind == insn.ops[1].kind == "reg" \
            and insn.ops[0].reg == insn.ops[1].reg:
        regs.discard(insn.ops[0].reg)
    if insn.mnemonic.startswith("v") and len(insn.ops) == 3 and insn.ops[1].kind == insn.ops[2].kind == "reg" \
            and insn.ops[1].reg == insn.ops[2].reg and insn.mnemonic in ("vpxor", "vxorps", "vxorpd"):
        regs.discard(insn.ops[1].reg)
    return regs


def _writes(insn):
    w = {r for r in insn.regs_write if r in TRACKED}
    if insn.is_call():
        w |= CALL_CLOBBERS & TRACKED
    return w


def entry_uses(dec, entry):
    """``{register: first reading instruction}`` for tracked registers some path
    from ``entry`` reads before writing; plus the graph."""
    g = vtable.local_graph(dec, entry)
    order = sorted(g.insns)
    written = {pc: None for pc in order}            # must-written set at instruction entry (None = top)
    written[entry] = frozenset()
    succs = {pc: set() for pc in order}
    for pc, ps in g.preds.items():
        for p in ps:
            if p in succs:
                succs[p].add(pc)
    changed = True
    while changed:
        changed = False
        for pc in order:
            if written[pc] is None:
                continue
            out = written[pc] | _writes(g.insns[pc])
            for s in succs[pc]:
                if s not in written:
                    continue
                new = out if written[s] is None else (written[s] & out)
                if new != written[s]:
                    written[s] = frozenset(new)
                    changed = True
    uses = {}
    for pc in order:
        if written[pc] is None:
            continue
        for r in _reads(g.insns[pc]) - written[pc]:
            uses.setdefault(r, g.insns[pc].text())
    return uses, g


class CallSites:
    """Direct call sites by target: every ``E8 rel32`` in executable sections
    whose displacement lands on the queried function, confirmed by decoding
    a ``call`` there (evidence about callers only; never used to discover
    functions). A byte scan, not a linear sweep: a site could in principle be
    an ``E8`` inside another instruction, so one site alone never refutes."""

    def __init__(self, img, dec):
        import struct
        self.dec, self.by_target, self.scanned = dec, {}, 0
        for name, start, size, flags in img.sections:
            if not flags & 4:
                continue
            try:
                blob = img.read(start, size)
            except Exception:
                continue
            self.scanned += size
            i = blob.find(b"\xe8")
            while 0 <= i <= len(blob) - 5:
                site = start + i
                target = (site + 5 + struct.unpack_from("<i", blob, i + 1)[0]) & ((1 << 64) - 1)
                self.by_target.setdefault(target, []).append(site)
                i = blob.find(b"\xe8", i + 1)

    def sites(self, target):
        out = []
        for site in self.by_target.get(target, [])[:256]:
            insn = self.dec.decode(site)
            if insn is not None and insn.is_call() and insn.direct_target() == target:
                out.append(insn.next)
        return out

    def value_uses(self, dec, target, limit=8):
        out = []
        for after in self.sites(target):
            va = after
            for _ in range(16):
                insn = dec.decode(va)
                if insn is None or insn.is_branch():
                    break
                if "rax" in _reads(insn):
                    out.append({"call_site": hex(after - 5), "use": insn.text()})
                    break
                if "rax" in _writes(insn):
                    break
                va = insn.next
            if len(out) >= limit:
                break
        return out


def _classes(params):
    counts = {"int": 0, "float": 0, "unknown": 0, "aggregate": 0}
    for p in params or ():
        c = (p.get("class") if isinstance(p, dict) else None) or "unknown"
        c = "int" if c in ("int", "pointer") else c
        counts[c if c in counts else "unknown"] += 1
    return counts


def check_prototype(img, dec, entry, candidates, call_sites=None, profile="best_effort"):
    """``candidates``: ``[(hypothesis_id, data)]`` (standard function_prototype
    payloads, with ``class`` already derived). Returns rows."""
    clock = Clock()
    prov = {"image": img.context()}
    if img.arch != "x86_64" or dec is None:
        r = abstain(SHAPE, VERSION, "parameters hold every argument register read", "UNSUPPORTED_ISA",
                    f"the register-use contract is x86-64 System V ({img.arch})", provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    if profile == "preflight":
        return [(hid, "ABSTAIN", receipt(f"{SHAPE}.preflight", VERSION, "the entry decodes", "preflight", "none",
                                         f"{entry:#x}", "PREFLIGHT_OK", provenance=prov)) for hid, _ in candidates]
    if img.kind == "elf" and entry == img.entry:
        r = abstain(SHAPE, VERSION, "parameters hold every argument register read", "PROCESS_ENTRY",
                    f"{entry:#x} is the ELF entry point: the loader enters it (rdx = fini pointer, rsp = argc), "
                    "it is not called under System V", provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    first = dec.decode(entry)
    if first is None or first.mnemonic.startswith("nop") or first.mnemonic == "int3":
        r = abstain(SHAPE, VERSION, "parameters hold every argument register read", "STARTS_WITH_PADDING",
                    f"{entry:#x} starts with alignment fill (`{first.text() if first else 'undecodable'}`), "
                    "not a function entry", provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    uses, g = entry_uses(dec, entry)
    k_int = max((INT_ARGS.index(r) + 1 for r in uses if r in INT_ARGS), default=0)
    k_float = max((FLOAT_ARGS.index(r) + 1 for r in uses if r in FLOAT_ARGS), default=0)
    variadic_seen = "rax" in uses
    prov = dict(prov, decoder=dec.version)
    coverage = {"instructions": len(g.insns), "graph_complete": not g.unresolved and not g.truncated,
                "registers_read_at_entry": {r: uses[r] for r in sorted(uses)}}
    returned = call_sites.value_uses(dec, entry) if call_sites is not None else None
    out = []
    for hid, data in candidates:
        data = data or {}
        params = data.get("parameters") or []
        variadic = bool(data.get("variadic"))
        c = _classes(params)
        common = dict(provenance=prov, coverage=coverage, assumptions=[ABI],
                      inputs={"entry": entry, "params": [p.get("class") for p in params if isinstance(p, dict)],
                              "variadic": variadic, "image": img.digest})
        shape = "parameters hold every argument register read"
        if variadic_seen and not variadic:
            out.append((hid, "FAIL", receipt(
                SHAPE, VERSION, shape, "dataflow", "contradiction",
                f"`{uses['rax']}` reads al before anything writes it: the variadic vector-count convention; this "
                "candidate is not variadic", "READS_VARIADIC_COUNT", witness={"reads": uses["rax"]}, **common)))
        elif variadic_seen or variadic:
            out.append((hid, "ABSTAIN", abstain(SHAPE, VERSION, shape, "VARIADIC_SPILL",
                                                ("the function saves the variadic register area" if variadic_seen else
                                                 "the candidate is variadic") + ", so register reads do not bound "
                                                "the fixed parameters", method="dataflow", **common)))
        elif c["aggregate"]:
            out.append((hid, "ABSTAIN", abstain(SHAPE, VERSION, shape, "AGGREGATE_CLASSIFICATION",
                                                "a by-value aggregate parameter's registers depend on its layout",
                                                method="dataflow", **common)))
        else:
            need = max(0, k_int - c["int"]) + max(0, k_float - c["float"])
            if need > c["unknown"]:
                reg = INT_ARGS[k_int - 1] if k_int > c["int"] else FLOAT_ARGS[k_float - 1]
                out.append((hid, "FAIL", receipt(
                    SHAPE, VERSION, shape, "dataflow", "contradiction",
                    f"`{uses[reg]}` reads {reg} at entry, before anything writes it: the function takes at least "
                    f"{k_int} integer/pointer and {k_float} floating argument(s); this candidate declares "
                    f"{len(params)} parameter(s) ({c['int']} integer/pointer, {c['float']} floating, "
                    f"{c['unknown']} unknown)", "ARGUMENT_REGISTER_READ",
                    witness={"register": reg, "reads": uses[reg], "lower_bound": {"int": k_int, "float": k_float}},
                    **common)))
            else:
                out.append((hid, "PASS", receipt(
                    SHAPE, VERSION, shape, "dataflow", "support",
                    f"its {len(params)} parameter(s) hold every argument register read at entry "
                    f"({k_int} integer/pointer, {k_float} floating)", "ARGUMENT_REGISTERS_COVERED",
                    witness={"lower_bound": {"int": k_int, "float": k_float}}, **common)))
        if returned:
            void = str(data.get("return_type", "")).strip() == "void"
            locator = {"field": "return_type"}
            w = {"uses": returned[:4]}
            if void:
                single = len({u["call_site"] for u in returned}) < 2
                out.append((hid, "FAIL", receipt(
                    RET, VERSION, "callers use a return value", "decode", "contradiction",
                    f"the caller at {returned[0]['call_site']} uses rax right after calling {entry:#x} "
                    f"(`{returned[0]['use']}`); this candidate returns void"
                    + (" (one call site: conditional)" if single else f" ({len(returned)} call sites)"),
                    "CALLER_USES_RETURN", scope="field", locator=locator, witness=w, conditional=single,
                    assumptions=[ABI, "callers were compiled against this function's real prototype",
                                 "call sites found by an E8 rel32 scan and confirmed by decoding"],
                    provenance=prov, inputs={"entry": entry, "return_type": "void"})))
            else:
                out.append((hid, "PASS", receipt(
                    RET, VERSION, "callers use a return value", "decode", "support",
                    f"{len(returned)} caller(s) use rax after the call, consistent with "
                    f"`{data.get('return_type')}`", "CALLER_USES_RETURN", scope="field", locator=locator,
                    witness=w, assumptions=[ABI], provenance=prov,
                    inputs={"entry": entry, "return_type": data.get("return_type")})))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


@xbin.plugin(
    name="prototype_validator",
    category=CATEGORY,
    display_name="Prototype Validator",
    description="Checks proposed prototypes against the argument registers the function reads at entry and "
                "callers' use of its return value (x86-64 System V).",
    is_validator=True,
)
class PrototypeValidator:
    def __init__(self):
        self.sites = {}

    def on_verify(self, task):
        img, dec, run, problem = open_binary(task.binary_id, task.binary_path)
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        if img is None:
            r = abstain(SHAPE, VERSION, "parameters hold every argument register read", problem[0], problem[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        sites = None
        if img.arch == "x86_64" and dec is not None:
            if task.binary_id not in self.sites:
                self.sites = {task.binary_id: CallSites(img, dec)}
            sites = self.sites[task.binary_id]
        for hid, verdict, r in check_prototype(img, dec, int(task.item_key, 16),
                                               [(h["id"], h.get("data")) for h in hyps], sites,
                                               profile=task.profile.get("profile", "best_effort")):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

"""Indirect-jump target computation by executing the original slice (x86-64).

``plan(decoder, branch_pc, entry)`` builds a local instruction graph from the
function entry over original direct transfers, walks the unique-predecessor
chain back from the indirect jump, and identifies

* the **bound**: a compare on the index followed by a conditional jump that
  sends out-of-range values away (``cmp edi,7; ja default``), or a mask
  (``and edi,7``) -- the data bound;
* the **index root**: when every definition between the function entry and
  the bound is a bijective transform of one argument register (mov, add/sub
  or lea by a constant, zero/sign extension of the compared width), any index
  value is produced by some argument value, so a case can start at the
  function entry with that argument -- a natural run under the ordinary call
  contract, not a forced value;
* the **free roots**: other registers the chain reads before writing.

``execute(runner, plan, budget)`` then runs each index from a fresh state, at
original addresses, through the original instructions and natural branches,
stopping right after the indirect jump chose its destination. Every case is
run twice with different fillings of the free roots; a destination that
changes with them depends on something the bound does not control, and the
case is unresolved.

Nothing here ranks or decides: the verifier compares the observed targets
with each candidate.
"""
from dataclasses import dataclass, field

from vreceipt import BudgetExceeded, Unsupported

ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
FILLS = (0x1111_2222_3333_4440, 0x7A5C_0F13_9D2E_6B80)
_GUARD_UPPER = {  # (mnemonic, continuing path) -> how the in-range values relate to the immediate
    ("ja", "fall"): "le", ("jnbe", "fall"): "le", ("jae", "fall"): "lt", ("jnb", "fall"): "lt",
    ("jnc", "fall"): "lt", ("jbe", "taken"): "le", ("jna", "taken"): "le", ("jb", "taken"): "lt",
    ("jc", "taken"): "lt", ("jnae", "taken"): "lt",
}


@dataclass
class LocalGraph:
    entry: int
    insns: dict = field(default_factory=dict)       # pc -> Insn
    preds: dict = field(default_factory=dict)       # pc -> set(pc)
    unresolved: list = field(default_factory=list)  # pcs of transfers not followed
    calls: list = field(default_factory=list)
    truncated: bool = False


def local_graph(dec, entry, limit=4096):
    g = LocalGraph(entry=entry)
    work = [entry]
    g.preds.setdefault(entry, set())
    while work:
        pc = work.pop()
        if pc in g.insns:
            continue
        if len(g.insns) >= limit:
            g.truncated = True
            break
        insn = dec.decode(pc)
        if insn is None:
            g.unresolved.append(pc)
            continue
        g.insns[pc] = insn
        succ = []
        if insn.is_ret() or insn.mnemonic in ("hlt", "ud2", "int3"):
            pass
        elif insn.is_call():
            g.calls.append(pc)
            succ = [insn.next]                       # returning-call continuation (assumed)
        elif insn.is_jump():
            t = insn.direct_target()
            if t is None:
                g.unresolved.append(pc)
            else:
                succ.append(t)
            if insn.is_cond_jump():
                succ.append(insn.next)
        else:
            succ = [insn.next]
        for s in succ:
            g.preds.setdefault(s, set()).add(pc)
            work.append(s)
    return g


@dataclass
class Plan:
    branch_pc: int
    entry: int
    chain: list                      # instruction pcs, execution order, ending at the branch
    start: int                       # where each case starts
    index_reg: str = None            # parent register compared / masked
    index_width: int = 32
    bound_pc: int = None
    bound_kind: str = None           # "compare" | "mask"
    bound_text: str = ""
    domain: list = field(default_factory=list)   # index values admitted
    domain_size: int = 0
    default_target: int = None       # where out-of-range values go
    root_reg: str = None             # the argument register the index is a bijection of
    root_offset: int = 0             # index = root + root_offset (mod 2**width)
    admissible: bool = False
    free_roots: list = field(default_factory=list)
    graph_complete: bool = True
    notes: list = field(default_factory=list)

    def describe(self):
        return {"branch": hex(self.branch_pc), "function": hex(self.entry), "start": hex(self.start),
                "slice": [hex(p) for p in self.chain], "bound": self.bound_text, "bound_kind": self.bound_kind,
                "index": f"{self.index_reg}/{self.index_width}",
                "index_root": (f"{self.root_reg}{self.root_offset:+d}" if self.root_reg else None),
                "default_target": hex(self.default_target) if self.default_target is not None else None,
                "domain_size": self.domain_size, "free_roots": self.free_roots,
                "local_graph_complete": self.graph_complete, "notes": self.notes}


def plan(dec, branch_pc, entry, max_chain=128):
    branch = dec.decode(branch_pc)
    if branch is None:
        raise Unsupported("UNDECODABLE_BRANCH", f"no instruction decodes at {branch_pc:#x}")
    if branch.is_call():
        raise Unsupported("INDIRECT_CALL_UNSUPPORTED", "indirect calls have no table bound to execute; "
                          "only indirect jumps are supported")
    if not branch.is_jump() or branch.direct_target() is not None:
        raise Unsupported("NOT_AN_INDIRECT_JUMP", f"`{branch.text()}` is not an indirect jump")
    g = local_graph(dec, entry)
    if branch_pc not in g.insns:
        raise Unsupported("BRANCH_NOT_REACHED", f"{branch_pc:#x} is not reached from the function entry "
                          f"{entry:#x} over direct transfers")
    chain = [branch_pc]
    cur = branch_pc
    while len(chain) < max_chain:
        preds = g.preds.get(cur, set())
        if len(preds) != 1 or cur == entry:
            break
        cur = next(iter(preds))
        if cur in chain:
            break
        chain.insert(0, cur)
    p = Plan(branch_pc=branch_pc, entry=entry, chain=chain, start=chain[0],
             graph_complete=not g.unresolved or g.unresolved == [branch_pc])
    if g.truncated:
        p.graph_complete = False
    if not p.graph_complete:
        p.notes.append("the local graph has unresolved transfers: predecessors may be missing")
    if g.calls:
        p.notes.append("calls on the examined graph are assumed to return to their continuation")
    _find_bound(dec, p, g)
    if p.bound_kind is None:
        raise Unsupported("NO_INDEX_BOUND", "no compare-and-branch or mask bounds an index on the unique path "
                          f"into {branch_pc:#x}; the target set is not a closed local computation")
    _find_root(dec, p)
    _free_roots(dec, p)
    return p


def _find_bound(dec, p, g):
    chain = p.chain
    for i in range(len(chain) - 2, -1, -1):
        insn = dec.decode(chain[i])
        if insn.is_cond_jump() and i > 0:
            setter = dec.decode(chain[i - 1])
            if setter.mnemonic != "cmp" or len(setter.ops) != 2 or setter.ops[0].kind != "reg" \
                    or setter.ops[1].kind != "imm":
                continue
            path = "taken" if chain[i + 1] == insn.direct_target() and chain[i + 1] != insn.next else "fall"
            rel = _GUARD_UPPER.get((insn.mnemonic, path))
            if rel is None:
                continue
            width = setter.ops[0].width
            bound = setter.ops[1].imm & ((1 << width) - 1)
            hi = bound if rel == "le" else bound - 1
            if hi < 0:
                continue
            if _redefined(dec, chain[i + 1:-1], setter.ops[0].reg):
                p.notes.append(f"the compared register is redefined after {setter.text()}; "
                               "the bound may not hold for the dispatched index")
            p.index_reg, p.index_width = setter.ops[0].reg, width
            p.bound_pc, p.bound_kind = setter.address, "compare"
            p.bound_text = f"{setter.text()}; {insn.text()} (in range: index <= {hi:#x}, unsigned)"
            p.default_target = insn.next if path == "taken" else insn.direct_target()
            p.domain_size = hi + 1
            p.domain = _cases(hi)
            return
    for i in range(len(chain) - 2, -1, -1):
        insn = dec.decode(chain[i])
        if insn.mnemonic == "and" and len(insn.ops) == 2 and insn.ops[0].kind == "reg" \
                and insn.ops[1].kind == "imm":
            mask = insn.ops[1].imm & ((1 << insn.ops[0].width) - 1)
            if mask > 0xFFFF or _redefined(dec, chain[i + 1:-1], insn.ops[0].reg):
                continue
            p.index_reg, p.index_width = insn.ops[0].reg, insn.ops[0].width
            p.bound_pc, p.bound_kind = insn.address, "mask"
            values = [v for v in range(mask + 1) if v & ~mask == 0]
            p.bound_text = f"{insn.text()} (index in the {len(values)} values under mask {mask:#x})"
            p.domain_size = len(values)
            p.domain = values if len(values) <= 256 else _sample(values)
            return


def _redefined(dec, pcs, reg):
    """Is ``reg`` overwritten before the dispatch consumes it? An instruction
    that reads it (the table load ``movsxd rax,[rdx+rax*4]``, a zero-extending
    ``mov eax,eax``) consumes the bounded value, whatever it writes."""
    for pc in pcs:
        insn = dec.decode(pc)
        if insn is None:
            return True
        if reg in insn.regs_read:
            return False
        if reg in insn.regs_write:
            return True
    return False


def _cases(hi):
    if hi + 1 <= 256:
        return list(range(hi + 1))
    vals = {0, 1, hi - 1, hi, hi // 2}
    k = 1
    while (1 << k) - 1 <= hi:
        vals |= {(1 << k) - 1, min(1 << k, hi)}
        k += 1
    return sorted(v for v in vals if 0 <= v <= hi)[:32]


def _sample(values):
    step = max(1, len(values) // 32)
    return values[::step][:32]


def _find_root(dec, p):
    """Is the index at the bound a bijection of one argument register, along
    the only path from the function entry?"""
    if p.start != p.entry:
        p.notes.append("the path into the bound has a join before the function entry: the index is forced at "
                       "the bound, not derived from an argument")
        return
    reg, offset, width = p.index_reg, 0, p.index_width
    for pc in reversed(p.chain[:p.chain.index(p.bound_pc)]):
        insn = dec.decode(pc)
        if reg not in insn.regs_write:
            continue
        m, ops = insn.mnemonic, insn.ops
        if m in ("mov", "movsxd", "movzx") and len(ops) == 2 and ops[1].kind == "reg" and ops[0].reg == reg \
                and ops[1].width >= width:
            reg = ops[1].reg
        elif m in ("add", "sub") and len(ops) == 2 and ops[0].reg == reg and ops[1].kind == "imm":
            offset += ops[1].imm if m == "add" else -ops[1].imm
        elif m == "lea" and ops[1].kind == "mem" and ops[1].base and not ops[1].index and ops[1].base != "rip":
            offset += ops[1].disp
            reg = ops[1].base
        else:
            p.notes.append(f"the index is computed by `{insn.text()}`, not a supported bijection of an argument")
            return
    if reg in ARG_REGS:
        p.root_reg, p.root_offset, p.admissible = reg, offset, True
    else:
        p.notes.append(f"the index derives from {reg}, which is not an argument register")


def _free_roots(dec, p):
    written, free = set(), []
    for pc in p.chain:
        insn = dec.decode(pc)
        for r in sorted(insn.regs_read):
            if r not in written and r not in free and r not in ("rsp", "rip", "rflags") and r != p.root_reg \
                    and not (p.root_reg is None and r == p.index_reg):
                free.append(r)
        written |= insn.regs_write
    p.free_roots = free


@dataclass
class Case:
    index: int
    target: int = None
    status: str = "ok"              # ok | default | unresolved | not_code | error
    detail: str = ""
    reads: list = field(default_factory=list)
    origin: str = "synthetic_entry"
    interventions: list = field(default_factory=list)


def execute(runner, p, budget, max_insns=20_000):
    """Run every index in ``p.domain`` (and one past the bound, which must not
    dispatch). Returns ``(cases, guard_check)``."""
    img = runner.image
    gprs = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
    sp = runner.stack_top - 8                               # (rsp + 8) % 16 == 0 at the entry
    ret = runner.sentinel(0)
    stack = [(sp, ret.to_bytes(8, "little"))]
    mask = (1 << p.index_width) - 1

    def one(index, fill):
        regs = {r: fill ^ (i * 0x0101_0101_0101) for i, r in enumerate(gprs)}
        regs["rsp"] = sp
        interventions = None
        if p.admissible:
            regs[p.root_reg] = (regs[p.root_reg] & ~mask) | ((index - p.root_offset) & mask)
            origin = "synthetic_entry"
        else:
            interventions = {p.bound_pc: {p.index_reg: index}}
            origin = "forced"
        budget.debit("execution")
        r = runner.run(p.start, regs=regs, memory=stack, stop_pcs={ret} | (
            {p.default_target} if p.default_target is not None else set()), transfer_pc=p.branch_pc,
            max_insns=max_insns, interventions=interventions, record_reads=True)
        return r, origin

    cases = []
    for index in p.domain:
        if budget.expired():
            break
        try:
            runs = [one(index, f) for f in FILLS]
        except BudgetExceeded:
            break
        (r1, origin), (r2, _) = runs
        c = Case(index=index, origin=origin, interventions=r1.interventions)
        if r1.stop_reason != "after_transfer" or r2.stop_reason != "after_transfer":
            c.status = "unresolved"
            c.detail = f"stopped: {r1.stop_reason} at {hex(r1.stop_pc or 0)}" + (f" ({r1.error})" if r1.error else "")
            if r1.stop_reason == "stop_pc" and r1.stop_pc == p.default_target:
                c.status, c.detail = "default", "went to the out-of-range target"
        elif r1.transfer[1] != r2.transfer[1]:
            c.status = "unresolved"
            c.detail = (f"destination depends on an unbound root ({hex(r1.transfer[1])} vs "
                        f"{hex(r2.transfer[1])} under different fillings of {', '.join(p.free_roots) or 'registers'})")
        else:
            c.target = r1.transfer[1]
            if not img.is_executable(c.target):
                c.status, c.detail = "not_code", f"{c.target:#x} is not in an executable segment"
            c.reads = [{"pc": hex(pc), "address": hex(addr), "size": size, "value": hex(val),
                        "memory": "immutable" if img.is_immutable(addr, size) else
                        "stack" if runner.is_stack(addr) else "writable"} for pc, addr, size, val in r1.reads][:8]
        cases.append(c)
    guard = None
    if p.bound_kind == "compare" and not budget.expired() and len(cases) == len(p.domain):
        over = p.domain_size                                # one past the last admitted index
        try:
            r, _ = one(over, FILLS[0])
        except BudgetExceeded:
            return cases, None
        guard = {"index": over, "stop": r.stop_reason, "at": hex(r.stop_pc) if r.stop_pc is not None else None,
                 "dispatched": r.stop_reason == "after_transfer"}
    return cases, guard

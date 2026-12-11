"""Function Interface Analysis for x86-64 System V (bounded, static).

Follows the original instructions from a proposed entry under the ordinary
call contract and records what each path does with the frame:

* ``rsp = SP0`` and the eight bytes at ``SP0`` hold the entry return address
  ``RA0`` (an identity token, not a guessed integer); every other register
  holds its own initial token (``rbx0`` ...);
* at each ``ret`` it records the return origin (``RA0`` -- a normal return --
  or e.g. ``EntryMemory(+8)``, the caller's slot above it), the stack pointer
  after the return (normal: ``SP0+8``), and whether the callee-saved registers
  (rbx, rbp, r12-r15) hold their entry tokens;
* it records which instructions the invocation owns (reached through its own
  live frame), direct jumps that hand the frame on (tail transfers), and what
  it could not follow.

Values: ``("U",)`` unknown, ``("C", width, bits)`` constant, ``("I", name)``
initial token, ``("B", base, offset)`` token plus offset, ``("M", offset,
width)`` untouched entry memory at SP0+offset. The stack is tracked per byte
relative to SP0; an unknown-address store that may alias the stack makes all
of it unknown (never "known different").

States are joined per program point (a value survives a join only if equal
in every incoming state), so the analysis is a bounded dataflow fixpoint, not
a path enumeration. Calls use a declared ABI summary (``CALL_SUMMARY``) and
their continuations are owned only when a normal return later proves the
frame continued. Assumptions are reported with every result.
"""
from dataclasses import dataclass, field

U = ("U",)
CALLEE_SAVED = ("rbx", "rbp", "r12", "r13", "r14", "r15")
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
GPRS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp") + tuple(f"r{n}" for n in range(8, 16))
ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
RA0 = ("I", "RA0")
ABI = "x86-64 System V, ordinary call entry: rsp=SP0, [SP0..SP0+8)=RA0, (SP0+8) % 16 == 0"
CALL_SUMMARY = ("direct and indirect calls return normally with rsp unchanged and rbx, rbp, r12-r15 "
                "preserved; they may write caller stack objects whose address escaped, never the "
                "return-address slot; rax, rcx, rdx, rsi, rdi, r8-r11 and flags are clobbered")
NO_FRAME_ALIAS = "stores through pointers not derived from SP0 do not alias the current frame"
UNESCAPED_FRAME = ("while no address of this frame has escaped (to a call or to memory), a store through an "
                   "untracked address cannot reach the frame below SP0+8; it may reach the caller's area above")
_TRAPS = ("hlt", "ud2", "int3", "ud1", "ud0")
_NOPS = ("nop", "endbr64", "endbr32", "pause", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta",
         "lfence", "mfence", "sfence")
_COND = {  # jcc mnemonic -> (family, polarity)
    "je": ("e", 1), "jz": ("e", 1), "jne": ("e", 0), "jnz": ("e", 0),
    "jb": ("b", 1), "jc": ("b", 1), "jnae": ("b", 1), "jae": ("b", 0), "jnb": ("b", 0), "jnc": ("b", 0),
    "jbe": ("be", 1), "jna": ("be", 1), "ja": ("be", 0), "jnbe": ("be", 0),
    "jl": ("l", 1), "jnge": ("l", 1), "jge": ("l", 0), "jnl": ("l", 0),
    "jle": ("le", 1), "jng": ("le", 1), "jg": ("le", 0), "jnle": ("le", 0),
    "js": ("s", 1), "jns": ("s", 0), "jo": ("o", 1), "jno": ("o", 0), "jp": ("p", 1), "jpe": ("p", 1),
    "jnp": ("p", 0), "jpo": ("p", 0),
}


def C(width, value):
    return ("C", width, value & ((1 << width) - 1))


def signed(width, bits):
    return bits - (1 << width) if bits & (1 << (width - 1)) else bits


def show(v):
    """A value as receipt text."""
    k = v[0]
    if k == "U":
        return "unknown"
    if k == "C":
        return f"{v[2]:#x}"
    if k == "I":
        return v[1]
    if k == "B":
        return f"{v[1]}{v[2]:+#x}" if v[2] else v[1]
    if k == "M":
        return f"EntryMemory(SP0{v[1]:+#x},{v[2]})"
    return str(v)


@dataclass
class State:
    pc: int
    regs: dict
    stack: dict                      # offset -> ("v", value, byte index) | ("b", byte) | ("u",)
    default: str = "entry"           # untouched bytes: "entry" (EntryMemory) or "unknown"
    flags: tuple = None              # (op, a, b, width) of the last flag writer, or None
    guards: frozenset = frozenset()  # (flags, family, polarity) tested on this path
    conts: frozenset = frozenset()   # call-continuation addresses on the path
    basis: str = "entry"             # how this pc was reached: entry, direct, cont, released_jmp
    joined: bool = False
    assumptions: frozenset = frozenset()
    escaped: bool = False            # a frame address reached a call or non-stack memory
    high_unknown: bool = False       # untouched bytes at SP0+8 and above may have been overwritten

    def key(self):
        return (self.pc, tuple(sorted(self.regs.items())), tuple(sorted(self.stack.items())), self.default,
                self.flags, self.guards, self.escaped, self.high_unknown)

    def copy(self, **kw):
        s = State(self.pc, dict(self.regs), dict(self.stack), self.default, self.flags, self.guards, self.conts,
                  self.basis, self.joined, self.assumptions, self.escaped, self.high_unknown)
        for k, v in kw.items():
            setattr(s, k, v)
        return s


def initial_state(entry):
    regs = {r: ("I", f"{r}0") for r in GPRS}
    regs["rsp"] = ("B", "SP0", 0)
    stack = {i: ("v", RA0, i) for i in range(8)}
    return State(pc=entry, regs=regs, stack=stack)


# ----------------------------------------------------------------- values --

def _add(v, delta, width=64):
    if v[0] == "C":
        return C(width, v[2] + delta)
    if width != 64:
        return U
    if v[0] == "B":
        return ("B", v[1], v[2] + delta)
    if v[0] == "I":
        return ("B", v[1], delta) if delta else v
    return U


def _norm(v):
    return ("I", v[1]) if v[0] == "B" and v[2] == 0 and v[1] != "SP0" else v


def _sp_offset(v):
    return v[2] if v[0] == "B" and v[1] == "SP0" else None


def _load(st, off, n):
    cells = [st.stack.get(off + i) for i in range(n)]
    if all(c is None for c in cells):
        if st.high_unknown and off + n > 8:
            return U
        return ("M", off, n * 8) if st.default == "entry" else U
    if all(c is not None and c[0] == "b" for c in cells):
        return C(n * 8, int.from_bytes(bytes(c[1] for c in cells), "little"))
    if n == 8 and all(c is not None and c[0] == "v" for c in cells):
        v0 = cells[0][1]
        if all(c[1] == v0 and c[2] == i for i, c in enumerate(cells)):
            return v0
    return U


def _store(st, off, n, value):
    if value[0] == "C":
        for i, b in enumerate((value[2] & ((1 << (n * 8)) - 1)).to_bytes(n, "little")):
            st.stack[off + i] = ("b", b)
    elif n == 8 and value[0] != "U":
        for i in range(8):
            st.stack[off + i] = ("v", value, i)
    else:
        for i in range(n):
            st.stack[off + i] = ("u",)


def _forget_stack(st):
    """An unknown store may have hit any stack byte -- or, while no frame
    address has escaped, any byte of the caller's area at SP0+8 and above."""
    if not st.escaped:
        st.high_unknown = True
        st.stack = {k: (("u",) if k >= 8 else v) for k, v in st.stack.items()}
        st.assumptions = st.assumptions | {UNESCAPED_FRAME}
        return
    st.default = "unknown"
    st.stack = {k: ("u",) for k in st.stack}


# ------------------------------------------------------------- analysis --

@dataclass
class Result:
    entry: int
    returns: list = field(default_factory=list)       # dicts, see _ret
    owned: dict = field(default_factory=dict)          # pc -> {"size", "basis", "cont", "from", "rsp"}
    tails: list = field(default_factory=list)          # {"pc", "target"}
    unresolved: list = field(default_factory=list)     # {"pc", "reason"}
    traps: list = field(default_factory=list)
    witnessed_conts: set = field(default_factory=set)
    steps: int = 0
    truncated: str = None                              # why the budget stopped it
    assumptions: set = field(default_factory=set)
    decoder: str = ""

    @property
    def complete(self):
        return not self.truncated and not self.unresolved

    def grounded(self, pc):
        o = self.owned.get(pc)
        if not o:
            return False
        return o["basis"] in ("entry", "direct") or (o["basis"] == "cont" and o["cont"] in self.witnessed_conts)

    def normal_returns(self):
        return [r for r in self.returns if r["origin"] == "RA0" and r["rsp"] == "SP0+0x8"]

    def bad_returns(self):
        """Returns through a known value other than RA0 (or with a known wrong stack)."""
        out = []
        for r in self.returns:
            if r["origin"] == "unknown" or r["rsp"] == "unknown":
                continue
            if r["origin"] != "RA0" or r["rsp"] != "SP0+0x8":
                out.append(r)
        return out


class Analyzer:
    """``Analyzer(decoder).run(entry, budget)``. ``entries`` (other proposed
    function entries) and ``region`` (an address range considered this
    function's neighbourhood) only decide which released-frame jumps are tail
    transfers rather than intraprocedural."""

    def __init__(self, decoder, max_visits=4, max_states=1024, max_steps=20_000):
        self.dec = decoder
        self.max_visits = max_visits
        self.max_states = max_states
        self.max_steps = max_steps

    def run(self, entry, budget=None, entries=(), region=None):
        res = Result(entry=entry, decoder=self.dec.version)
        res.assumptions.add(ABI)
        at_pc = {}                       # pc -> joined state seen so far
        visits = {}
        work = [initial_state(entry)]
        states = 0
        self._entries = set(entries) - {entry}
        self._region = region
        while work:
            if budget is not None and budget.expired():
                res.truncated = "wall-time budget"
                break
            if res.steps >= self.max_steps:
                res.truncated = f"{self.max_steps} instructions"
                break
            st = work.pop()
            prev = at_pc.get(st.pc)
            if prev is not None:
                merged = _join(prev, st)
                if merged.key() == prev.key() and merged.conts <= prev.conts and _rank(merged.basis) >= _rank(prev.basis):
                    continue                                    # nothing new here
                visits[st.pc] = visits.get(st.pc, 0) + 1
                if visits[st.pc] > self.max_visits:
                    res.truncated = f"{self.max_visits} visits at {st.pc:#x}"
                    continue
                st = merged
            at_pc[st.pc] = st
            states += 1
            if states > self.max_states:
                res.truncated = f"{self.max_states} states"
                break
            insn = self.dec.decode(st.pc)
            if insn is None:
                res.unresolved.append({"pc": hex(st.pc), "reason": "undecodable or unmapped bytes"})
                continue
            res.steps += 1
            o = res.owned.get(st.pc)
            if o is None or _rank(st.basis) > _rank(o["basis"]):
                res.owned[st.pc] = {"size": insn.size, "basis": st.basis,
                                    "cont": max(st.conts) if st.conts and st.basis == "cont" else None,
                                    "rsp": show(st.regs["rsp"]), "text": insn.text()}
            res.assumptions |= st.assumptions
            for nxt in self._step(st, insn, res):
                work.append(nxt)
        return res

    # ---------------------------------------------------------- transfer --
    def _step(self, st, insn, res):
        m = insn.mnemonic
        nxt = insn.next
        if m.startswith(("rep ", "repe ", "repne ", "repz ", "repnz ")):
            m = m.split(" ", 1)[1]
            return self._generic(st, insn, res, m)
        if m in _NOPS:
            return [self._go(st, nxt)]
        if m in _TRAPS:
            res.traps.append({"pc": hex(insn.address), "insn": insn.text()})
            return []
        if m == "ret" and not insn.ops:
            return self._ret(st, insn, res)
        if m in ("ret", "retf", "iret", "iretq", "iretd", "leave") and m != "leave":
            res.unresolved.append({"pc": hex(insn.address), "reason": f"unsupported return form `{insn.text()}`"})
            return []
        if m == "push":
            return self._push(st, insn, res)
        if m == "pop":
            return self._pop(st, insn, res)
        if m == "leave":
            s = st.copy()
            s.regs["rsp"] = s.regs["rbp"]
            off = _sp_offset(s.regs["rsp"])
            if off is None:
                res.unresolved.append({"pc": hex(insn.address), "reason": "leave with an untracked frame pointer"})
                return []
            s.regs["rbp"] = _load(s, off, 8)
            s.regs["rsp"] = ("B", "SP0", off + 8)
            return [self._go(s, nxt)]
        if m == "call":
            return self._call(st, insn, res)
        if m == "jmp":
            return self._jmp(st, insn, res)
        if m in _COND:
            return self._jcc(st, insn, res)
        if m in ("jrcxz", "jecxz", "loop", "loope", "loopne"):
            t = insn.direct_target()
            s = st.copy(flags=None)
            for r in insn.regs_write:
                if r in GPRS:
                    s.regs[r] = U
            return [self._go(s, nxt), self._go(s, t, "direct")] if t is not None else [self._go(s, nxt)]
        if m in ("mov", "movabs") and len(insn.ops) == 2:
            return self._mov(st, insn, res)
        if m == "lea" and len(insn.ops) == 2:
            s = st.copy()
            addr = self._addr(s, insn.ops[1], insn)
            self._set(s, insn.ops[0], addr if insn.ops[0].width == 64 else _trunc(addr, insn.ops[0].width), res, insn)
            return [] if s is None else [self._go(s, nxt)]
        if m in ("add", "sub") and len(insn.ops) == 2:
            return self._arith(st, insn, res, 1 if m == "add" else -1)
        if m in ("xor", "sub") and len(insn.ops) == 2 and insn.ops[0].kind == "reg" and insn.ops[1].kind == "reg" \
                and insn.ops[0].reg == insn.ops[1].reg and insn.ops[0].width == insn.ops[1].width:
            s = st.copy()
            self._flags(s, ("zero", insn.address))
            self._set(s, insn.ops[0], C(insn.ops[0].width, 0), res, insn)
            return [self._go(s, nxt)]
        if m in ("cmp", "test") and len(insn.ops) == 2:
            s = st.copy()
            a = self._read(s, insn.ops[0], insn)
            b = self._read(s, insn.ops[1], insn)
            self._flags(s, (m, a, b, insn.ops[0].width, insn.address))
            return [self._go(s, nxt)]
        return self._generic(st, insn, res, m)

    def _go(self, st, pc, edge="direct"):
        """The successor at ``pc``. Its ownership basis is the weaker of how
        the path got here and the edge taken: direct flow keeps it, a call
        continuation makes it ``cont``, a released-frame jump ``released_jmp``."""
        s = st.copy()
        s.pc = pc
        cur = "direct" if st.basis == "entry" else st.basis
        s.basis = cur if _rank(cur) <= _rank(edge) else edge
        return s

    def _addr(self, st, op, insn):
        if op.kind != "mem" or op.segment:
            return U
        if op.base == "rip":
            base = C(64, insn.next)
        elif op.base:
            base = st.regs.get(op.base, U)
        else:
            base = C(64, 0)
        v = _add(base, op.disp)
        if op.index:
            idx = st.regs.get(op.index, U)
            if idx[0] == "C" and v[0] in ("C", "B"):
                v = _add(v, signed(64, idx[2]) * op.scale)
            else:
                return U
        return _norm(v)

    def _read(self, st, op, insn):
        if op.kind == "imm":
            return C(op.width or 64, op.imm)
        if op.kind == "reg":
            v = st.regs.get(op.reg, U)
            if op.width == 64 and op.bit_offset == 0:
                return v
            return _trunc(v, op.width, op.bit_offset)
        if op.kind == "mem":
            addr = self._addr(st, op, insn)
            off = _sp_offset(addr)
            n = max(1, op.width // 8)
            if off is not None:
                return _load(st, off, n)
            if addr[0] == "C" and self.dec.image.is_immutable(addr[2], n):
                return C(n * 8, self.dec.image.read_uint(addr[2], n))
            return U
        return U

    def _set(self, st, op, value, res, insn):
        """Write ``value`` to a destination operand (register or memory)."""
        if op.kind == "reg":
            if op.reg not in GPRS:
                return
            if op.width == 64:
                st.regs[op.reg] = value
            elif op.width == 32:
                st.regs[op.reg] = C(64, value[2]) if value[0] == "C" else U     # 32-bit writes zero-extend
            else:
                old = st.regs.get(op.reg, U)
                if old[0] == "C" and value[0] == "C":
                    mask = ((1 << op.width) - 1) << op.bit_offset
                    st.regs[op.reg] = C(64, (old[2] & ~mask) | ((value[2] << op.bit_offset) & mask))
                else:
                    st.regs[op.reg] = U
        elif op.kind == "mem":
            self._mem_write(st, op, value, insn)

    def _mem_write(self, st, op, value, insn, size=None):
        addr = self._addr(st, op, insn)
        n = size or max(1, op.width // 8)
        off = _sp_offset(addr)
        if off is not None:
            _store(st, off, n, value)
        else:
            if _sp_offset(value) is not None:
                st.escaped = True                           # a frame address stored outside the frame
            if addr[0] == "C":
                pass                                        # a global: not the stack
            elif addr[0] in ("B", "I") and addr[1] != "SP0":
                st.assumptions = st.assumptions | {NO_FRAME_ALIAS}
            else:
                _forget_stack(st)

    def _mov(self, st, insn, res):
        s = st.copy()
        dst, src = insn.ops
        v = self._read(s, src, insn)
        if dst.kind == "reg" and dst.reg == "rsp" and _sp_offset(v) is None:
            res.unresolved.append({"pc": hex(insn.address), "reason": "stack pointer replaced by an untracked value"})
            return []
        self._set(s, dst, v, res, insn)
        return [self._go(s, insn.next)]

    def _arith(self, st, insn, res, sign):
        s = st.copy()
        dst, src = insn.ops
        a, b = self._read(s, dst, insn), self._read(s, src, insn)
        w = dst.width
        if b[0] == "C" and a[0] in ("C", "B", "I"):
            r = _add(a, sign * signed(w, b[2]), w) if w == 64 or a[0] == "C" else U
        else:
            r = U
        self._flags(s, ("sub" if sign < 0 else "add", a, b, w, insn.address))
        if dst.kind == "reg" and dst.reg == "rsp" and _sp_offset(r) is None:
            res.unresolved.append({"pc": hex(insn.address), "reason": f"untracked stack adjustment `{insn.text()}`"})
            return []
        self._set(s, dst, _norm(r) if r[0] != "U" else r, res, insn)
        return [self._go(s, insn.next)]

    def _push(self, st, insn, res):
        s = st.copy()
        op = insn.ops[0] if insn.ops else None
        if op is None or (op.kind == "reg" and op.width != 64) or (op.kind == "mem" and op.width != 64):
            res.unresolved.append({"pc": hex(insn.address), "reason": f"unsupported push form `{insn.text()}`"})
            return []
        v = C(64, op.imm) if op.kind == "imm" else self._read(s, op, insn)
        off = _sp_offset(s.regs["rsp"])
        if off is None:
            res.unresolved.append({"pc": hex(insn.address), "reason": "push with an untracked stack pointer"})
            return []
        s.regs["rsp"] = ("B", "SP0", off - 8)
        _store(s, off - 8, 8, v)
        return [self._go(s, insn.next)]

    def _pop(self, st, insn, res):
        s = st.copy()
        op = insn.ops[0] if insn.ops else None
        off = _sp_offset(s.regs["rsp"])
        if op is None or op.kind != "reg" or op.width != 64 or op.reg == "rsp" or off is None:
            res.unresolved.append({"pc": hex(insn.address), "reason": f"unsupported pop `{insn.text()}`"})
            return []
        s.regs[op.reg] = _load(s, off, 8)
        s.regs["rsp"] = ("B", "SP0", off + 8)
        return [self._go(s, insn.next)]

    def _ret(self, st, insn, res):
        off = _sp_offset(st.regs["rsp"])
        origin = _load(st, off, 8) if off is not None else U
        after = ("B", "SP0", off + 8) if off is not None else U
        saved = {}
        for r in CALLEE_SAVED:
            v = st.regs.get(r, U)
            saved[r] = "preserved" if v == ("I", f"{r}0") else "unknown" if v[0] == "U" else f"holds {show(v)}"
        rsp_text = f"SP0{off + 8:+#x}" if off is not None else "unknown"
        entry = {"pc": hex(insn.address), "origin": show(origin), "rsp": rsp_text, "callee_saved": saved,
                 "joined": st.joined, "via_call": bool(st.conts), "basis": st.basis, "default_stack": st.default}
        res.returns.append(entry)
        if origin == RA0 and off == 0:
            res.witnessed_conts |= set(st.conts)
        return []

    def _call(self, st, insn, res):
        s = st.copy(flags=None)
        target = insn.direct_target()
        for r in CALLER_SAVED:
            s.regs[r] = U
        # stack objects whose address escaped may be written by the callee
        escaped = [(_sp_offset(v)) for r, v in st.regs.items() if r != "rsp" and _sp_offset(v) is not None]
        if escaped:
            s.escaped = True
            low = min(escaped)
            for k in list(s.stack):
                if low <= k < 0:
                    s.stack[k] = ("u",)
        s.assumptions = s.assumptions | {CALL_SUMMARY}
        if insn.next in self._entries:
            # The continuation is another proposed function: the call may never
            # return (exit, abort, a noreturn helper). Ownership stops here.
            res.unresolved.append({"pc": hex(insn.address), "reason": f"the call's continuation {insn.next:#x} "
                                   "is another proposed entry; the call may not return"})
            res.owned.setdefault(insn.address, {}).update(call_target=hex(target) if target is not None else None)
            return []
        s.conts = s.conts | {insn.next}
        out = self._go(s, insn.next, "cont")
        res.owned.setdefault(insn.address, {}).update(call_target=hex(target) if target is not None else None)
        return [out]

    @staticmethod
    def _flags(st, flags):
        """A new flag writer: guards recorded on an earlier execution of the
        same instruction no longer describe the current flags."""
        st.flags = flags
        st.guards = frozenset(g for g in st.guards if g[0][-1] != flags[-1])

    def _released(self, st):
        """The frame is handed on intact: rsp at SP0, RA0 still in its slot,
        callee-saved registers restored."""
        return (_sp_offset(st.regs["rsp"]) == 0 and _load(st, 0, 8) == RA0
                and all(st.regs.get(r) == ("I", f"{r}0") for r in CALLEE_SAVED))

    def _jmp(self, st, insn, res):
        t = insn.direct_target()
        if t is None:
            if self._released(st):
                # e.g. a PLT stub `jmp [rip+GOT]`: the intact frame goes to
                # whatever the pointer names -- a tail transfer.
                res.tails.append({"pc": hex(insn.address), "target": f"indirect `{insn.op_str}`"})
            else:
                res.unresolved.append({"pc": hex(insn.address), "reason": f"indirect jump `{insn.text()}`"})
            return []
        if self._released(st):
            inside = self._region is not None and self._region[0] <= t < self._region[1]
            if t in self._entries or not inside:
                res.tails.append({"pc": hex(insn.address), "target": hex(t)})
                return []
            return [self._go(st, t, "released_jmp")]
        return [self._go(st, t, "direct")]

    def _jcc(self, st, insn, res):
        t = insn.direct_target()
        family, pol = _COND[insn.mnemonic]
        outcome = _eval(st.flags, family) if st.flags else None
        if outcome is None and st.flags is not None:
            for g in st.guards:
                if g[0] == st.flags and g[1] == family:
                    outcome = g[2]                       # the same test already decided on this path
        taken_if = None if outcome is None else (outcome == bool(pol))
        out = []
        if taken_if in (None, True) and t is not None:
            s = self._go(st, t, "direct")
            if outcome is None and st.flags is not None:
                s.guards = st.guards | {(st.flags, family, bool(pol))}
            out.append(s)
        if taken_if in (None, False):
            s = self._go(st, insn.next)
            if outcome is None and st.flags is not None:
                s.guards = st.guards | {(st.flags, family, not pol)}
            out.append(s)
        if t is None:
            res.unresolved.append({"pc": hex(insn.address), "reason": "conditional branch without a direct target"})
        return out

    def _generic(self, st, insn, res, m):
        """An operation the interpreter does not model: keep only what is
        known about its reads and writes, and kill the rest."""
        s = st.copy(flags=None)
        if "rsp" in insn.regs_write and m not in ("cpuid", "rdtsc"):
            res.unresolved.append({"pc": hex(insn.address), "reason": f"unmodeled stack-pointer write `{insn.text()}`"})
            return []
        for r in insn.regs_write:
            if r in GPRS:
                s.regs[r] = U
        for op in insn.ops:
            if op.kind == "mem" and op.write:
                if m.startswith("stos") or m.startswith("movs"):
                    self._string_store(s, insn)
                else:
                    self._mem_write(s, op, U, insn)
        if m.startswith(("stos", "movs")) and not any(op.kind == "mem" and op.write for op in insn.ops):
            self._string_store(s, insn)
        if m == "syscall":
            for r in ("rax", "rcx", "r11"):
                s.regs[r] = U
        return [self._go(s, insn.next)]

    def _string_store(self, st, insn):
        rdi, rcx = st.regs.get("rdi", U), st.regs.get("rcx", U)
        off = _sp_offset(rdi)
        unit = {"b": 1, "w": 2, "d": 4, "q": 8}.get(insn.mnemonic.split()[-1][-1], 8)
        if off is not None and rcx[0] == "C" and rcx[2] * unit <= 4096:
            for i in range(rcx[2] * unit):
                st.stack[off + i] = ("u",)
        elif rdi[0] in ("B", "I") and rdi[1] != "SP0":
            st.assumptions = st.assumptions | {NO_FRAME_ALIAS}
        else:
            _forget_stack(st)
        for r in ("rdi", "rsi", "rcx"):
            st.regs[r] = U


def _trunc(v, width, bit_offset=0):
    if v[0] == "C":
        return C(width, v[2] >> bit_offset)
    return U


def _eval(flags, family):
    """The concrete outcome of a condition family, or None."""
    if not flags:
        return None
    if flags[0] == "zero":
        return {"e": True, "be": True, "le": True, "b": False, "l": False, "s": False, "o": False}.get(family)
    op, a, b, w = flags[:4]
    if a[0] != "C" or b[0] != "C":
        return None
    x, y = a[2], b[2]
    if op in ("cmp", "sub"):
        r = (x - y) & ((1 << w) - 1)
        sx, sy, sr = signed(w, x), signed(w, y), signed(w, r)
        return {"e": r == 0, "b": x < y, "be": x <= y, "l": sx < sy, "le": sx <= sy, "s": sr < 0,
                "o": (sx - sy) != sr}.get(family)
    if op == "test":
        r = x & y
        return {"e": r == 0, "s": signed(w, r) < 0, "b": False, "o": False,
                "be": r == 0, "l": signed(w, r) < 0, "le": r == 0 or signed(w, r) < 0}.get(family)
    return None


def _rank(basis):
    return {"entry": 3, "direct": 3, "cont": 2, "released_jmp": 1}.get(basis, 0)


def _join(a, b):
    """The join of two states at one program point: values equal in both
    survive, anything else becomes unknown."""
    regs = {r: (a.regs.get(r, U) if a.regs.get(r, U) == b.regs.get(r, U) else U) for r in GPRS}
    stack = {}
    for k in set(a.stack) | set(b.stack):
        ca, cb = a.stack.get(k), b.stack.get(k)
        if ca is None and a.default == "entry" and cb is None and b.default == "entry":
            continue
        stack[k] = ca if ca == cb else ("u",)
    default = "entry" if a.default == b.default == "entry" else "unknown"
    if default == "unknown":
        stack = {k: v for k, v in stack.items()}
    basis = a.basis if _rank(a.basis) >= _rank(b.basis) else b.basis
    return State(pc=a.pc, regs=regs, stack=stack, default=default,
                 flags=a.flags if a.flags == b.flags else None, guards=a.guards & b.guards,
                 conts=a.conts | b.conts, basis=basis, joined=True, assumptions=a.assumptions | b.assumptions,
                 escaped=a.escaped or b.escaped, high_unknown=a.high_unknown or b.high_unknown)

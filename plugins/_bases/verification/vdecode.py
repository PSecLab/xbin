"""Instruction access: decode original bytes at an address, with operands
normalized for the abstract interpreters (vfia) and slicers (vtable).

Only what a check needs is normalized: register operands become
``(parent_register, width_bits)``, memory operands carry base, index, scale,
displacement and access size, and every instruction keeps capstone's full
read/write register sets so an operation the interpreter does not model can
still kill exactly what it writes. Decoding an address does not make it
reachable code.
"""
from dataclasses import dataclass, field

from vimage import UnknownRead

# x86 general-purpose registers: every name -> (parent, width in bits, bit offset)
_X86_GPR = {}
for parent, names in {
    "rax": ("eax", "ax", "al", "ah"), "rbx": ("ebx", "bx", "bl", "bh"), "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"), "rsi": ("esi", "si", "sil", None), "rdi": ("edi", "di", "dil", None),
    "rbp": ("ebp", "bp", "bpl", None), "rsp": ("esp", "sp", "spl", None),
}.items():
    _X86_GPR[parent] = (parent, 64, 0)
    d, w, b, h = names
    _X86_GPR[d] = (parent, 32, 0)
    _X86_GPR[w] = (parent, 16, 0)
    _X86_GPR[b] = (parent, 8, 0)
    if h:
        _X86_GPR[h] = (parent, 8, 8)
for n in range(8, 16):
    _X86_GPR[f"r{n}"] = (f"r{n}", 64, 0)
    _X86_GPR[f"r{n}d"] = (f"r{n}", 32, 0)
    _X86_GPR[f"r{n}w"] = (f"r{n}", 16, 0)
    _X86_GPR[f"r{n}b"] = (f"r{n}", 8, 0)
X86_GPRS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp") + tuple(f"r{n}" for n in range(8, 16))


def _segment(name):
    """fs/gs address thread-local storage; the others are flat in 64-bit mode."""
    return name if name in ("fs", "gs") else None


@dataclass
class Op:
    kind: str                      # reg | imm | mem
    reg: str = None                # parent register (reg kind)
    width: int = 0                 # bits
    bit_offset: int = 0
    imm: int = 0
    base: str = None               # mem: parent register or "rip"
    index: str = None
    scale: int = 1
    disp: int = 0
    segment: str = None
    write: bool = False
    read: bool = False


@dataclass
class Insn:
    address: int
    size: int
    bytes: bytes
    mnemonic: str
    op_str: str
    ops: list
    regs_read: set
    regs_write: set
    groups: set
    mode: str = "x86_64"
    raw: object = field(default=None, repr=False)

    @property
    def next(self):
        return self.address + self.size

    def text(self):
        return f"{self.address:#x}: {self.mnemonic} {self.op_str}".strip()

    def is_call(self):
        return "call" in self.groups

    def is_ret(self):
        return "ret" in self.groups

    def is_jump(self):
        return "jump" in self.groups

    def is_cond_jump(self):
        return self.is_jump() and self.mnemonic != "jmp"

    def is_branch(self):
        return self.is_call() or self.is_ret() or self.is_jump()

    def direct_target(self):
        """The target of a direct branch, or None."""
        if self.is_branch() and self.ops and self.ops[0].kind == "imm":
            return self.ops[0].imm
        return None


class Decoder:
    """Decode the image's bytes. ``mode``: x86_64, x86, arm, thumb."""

    def __init__(self, image, mode=None):
        import capstone
        self.image = image
        self.mode = mode or {"x86_64": "x86_64", "x86": "x86", "arm": "arm"}.get(image.arch)
        if self.mode is None:
            raise ValueError(f"no decoder for {image.arch}")
        arch, cmode = {
            "x86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
            "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
            "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
            "thumb": (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB),
        }[self.mode]
        if image.endian == "big":
            cmode |= capstone.CS_MODE_BIG_ENDIAN
        self._cs = capstone.Cs(arch, cmode)
        self._cs.detail = True
        self._capstone = capstone
        self._cache = {}

    @property
    def version(self):
        return "capstone " + ".".join(map(str, self._capstone.cs_version()[:2]))

    def decode(self, va):
        """The instruction at ``va``; None if the bytes are unmapped or invalid."""
        if va in self._cache:
            return self._cache[va]
        insn = None
        try:
            window = self.image.read(va, 16)
        except UnknownRead:
            window = b""
            for n in range(15, 0, -1):
                chunk = self.image.try_read(va, n)
                if chunk is not None:
                    window = chunk
                    break
        if window:
            for raw in self._cs.disasm(window, va, 1):
                insn = self._normalize(raw)
        self._cache[va] = insn
        return insn

    def _reg(self, reg_id):
        name = self._cs.reg_name(reg_id) if reg_id else None
        return name

    def _normalize(self, raw):
        cs = self._capstone
        ops = []
        if self.mode in ("x86_64", "x86"):
            from capstone import x86
            for o in raw.operands:
                access = getattr(o, "access", 0)
                if o.type == x86.X86_OP_REG:
                    name = self._reg(o.reg)
                    parent, width, off = _X86_GPR.get(name, (name, o.size * 8, 0))
                    ops.append(Op("reg", reg=parent, width=width, bit_offset=off,
                                  read=bool(access & cs.CS_AC_READ), write=bool(access & cs.CS_AC_WRITE)))
                elif o.type == x86.X86_OP_IMM:
                    ops.append(Op("imm", imm=o.imm & ((1 << 64) - 1) if o.imm < 0 and raw.mnemonic.startswith(("j", "call"))
                                  else o.imm, width=o.size * 8))
                elif o.type == x86.X86_OP_MEM:
                    m = o.mem
                    base = self._reg(m.base)
                    index = self._reg(m.index)
                    ops.append(Op("mem", base=_X86_GPR.get(base, (base,))[0] if base else None,
                                  index=_X86_GPR.get(index, (index,))[0] if index else None,
                                  scale=m.scale, disp=m.disp, width=o.size * 8,
                                  segment=_segment(self._reg(m.segment)) if m.segment else None,
                                  read=bool(access & cs.CS_AC_READ), write=bool(access & cs.CS_AC_WRITE)))
        else:
            from capstone import arm
            for o in raw.operands:
                if o.type == arm.ARM_OP_REG:
                    ops.append(Op("reg", reg=self._reg(o.reg), width=32))
                elif o.type == arm.ARM_OP_IMM:
                    ops.append(Op("imm", imm=o.imm, width=32))
                elif o.type == arm.ARM_OP_MEM:
                    ops.append(Op("mem", base=self._reg(o.mem.base), index=self._reg(o.mem.index),
                                  scale=o.mem.scale or 1, disp=o.mem.disp, width=32))
        try:
            rr, rw = raw.regs_access()
        except cs.CsError:
            rr, rw = raw.regs_read, raw.regs_write
        def parents(ids):
            out = set()
            for i in ids:
                name = self._reg(i)
                out.add(_X86_GPR.get(name, (name,))[0] if self.mode in ("x86_64", "x86") else name)
            return out
        groups = {self._cs.group_name(g) for g in raw.groups}
        mnemonic = raw.mnemonic
        for prefix in ("notrack ", "bnd "):              # CET / MPX hints: same transfer
            if mnemonic.startswith(prefix):
                mnemonic = mnemonic[len(prefix):]
        return Insn(address=raw.address, size=raw.size, bytes=bytes(raw.bytes), mnemonic=mnemonic,
                    op_str=raw.op_str, ops=ops, regs_read=parents(rr), regs_write=parents(rw),
                    groups=groups, mode=self.mode, raw=raw)

    def linear(self, start, end, limit=4096):
        """Decode [start, end) linearly (only for code a check has already
        established; never to discover code)."""
        out, va = [], start
        while va < end and len(out) < limit:
            insn = self.decode(va)
            if insn is None:
                break
            out.append(insn)
            va = insn.next
        return out

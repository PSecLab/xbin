"""Concrete execution of original code at original addresses (unicorn).

A ``Runner`` maps an ``Image`` (every loaded region at its link-time address,
file bytes plus zero-filled tails, RELATIVE relocations applied) and a
private stack, then runs bounded cases. Each case starts from a fresh copy of
the writable memory and the given registers -- never from the previous
case's leftovers -- and stops at:

* ``after_transfer``: the instruction at ``transfer_pc`` executed and the
  destination it chose is recorded *before* the destination runs;
* ``stop_pc``: one of the sentinel / checkpoint addresses was reached;
* ``left_region``: execution left the permitted address range before the
  transfer under test;
* ``unmapped`` / ``trap``: the program faulted (a target-program event, kept
  apart from runner errors);
* ``limit``: the instruction allowance ran out.

Everything a case changed (register assignments at checkpoints) is returned
as its ``interventions``; the caller labels the origin (``synthetic_entry``,
``forced``) accordingly. Unicorn only executes; nothing here interprets what
the result means.
"""
from dataclasses import dataclass, field

PAGE = 0x1000
STACK_BASE = 0x7FF000000000
STACK_SIZE = 0x100000
TLS_BASE = 0x7FE000000000
SENTINEL_BASE = 0x7FFD00000000      # a mapped page of traps: return / stop addresses
CANARY = 0x2F8A6C1D5B3E9000


@dataclass
class RunResult:
    stop_reason: str
    stop_pc: int = None
    transfer: tuple = None            # (source pc, destination)
    executed: int = 0
    regs: dict = field(default_factory=dict)
    reads: list = field(default_factory=list)      # (pc, address, size, value) when requested
    trace: list = field(default_factory=list)      # pcs, when requested (bounded)
    interventions: list = field(default_factory=list)
    error: str = None


class Unsupported(Exception):
    pass


_X86_64 = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
           "r14", "r15", "rip")


class Runner:
    def __init__(self, image):
        import unicorn
        from unicorn import x86_const
        self.u = unicorn
        self.image = image
        if image.arch == "x86_64":
            self.arch, self.mode = unicorn.UC_ARCH_X86, unicorn.UC_MODE_64
            self.regmap = {r: getattr(x86_const, f"UC_X86_REG_{r.upper()}") for r in _X86_64}
            self.pc_reg, self.sp_reg, self.width = "rip", "rsp", 8
        elif image.arch == "x86":
            self.arch, self.mode = unicorn.UC_ARCH_X86, unicorn.UC_MODE_32
            names = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip")
            self.regmap = {r: getattr(x86_const, f"UC_X86_REG_{r.upper()}") for r in names}
            self.pc_reg, self.sp_reg, self.width = "eip", "esp", 4
        elif image.arch == "arm":
            from unicorn import arm_const
            self.arch = unicorn.UC_ARCH_ARM
            self.mode = unicorn.UC_MODE_ARM if image.endian == "little" else unicorn.UC_MODE_ARM | unicorn.UC_MODE_BIG_ENDIAN
            names = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc", "cpsr"]
            self.regmap = {r: getattr(arm_const, f"UC_ARM_REG_{r.upper()}") for r in names}
            self.pc_reg, self.sp_reg, self.width = "pc", "sp", 4
        else:
            raise Unsupported(f"no execution adapter for {image.arch}")
        self.uc = unicorn.Uc(self.arch, self.mode)
        self._pristine = []                       # (va, bytes) of every mapped region
        mapped = set()
        for r in image.regions:
            lo, hi = r.start & ~(PAGE - 1), (r.end + PAGE - 1) & ~(PAGE - 1)
            for page in range(lo, hi, PAGE):
                if page not in mapped:
                    self.uc.mem_map(page, PAGE)
                    mapped.add(page)
            data = image.read(r.start, r.size)
            self.uc.mem_write(r.start, data)
            self._pristine.append((r.start, data))
        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        if self.width == 8:
            self.uc.mem_map(SENTINEL_BASE, PAGE)
            self.uc.mem_write(SENTINEL_BASE, b"\xcc" * PAGE)
        if image.arch == "x86_64":
            # Thread-local storage for fs:[0x28] (the stack-protector canary):
            # a fixed value, the same in every case.
            self.uc.mem_map(TLS_BASE, PAGE)
            self.uc.reg_write(x86_const.UC_X86_REG_FS_BASE, TLS_BASE)
        self.mapped = mapped
        self.version = "unicorn " + unicorn.__version__

    @property
    def stack_top(self):
        return STACK_BASE + STACK_SIZE // 2

    def reset(self):
        """Every region back to the original bytes; the stack zeroed."""
        for va, data in self._pristine:
            self.uc.mem_write(va, data)
        self.uc.mem_write(STACK_BASE, bytes(STACK_SIZE))
        if self.image.arch == "x86_64":
            self.uc.mem_write(TLS_BASE, bytes(PAGE))
            self.uc.mem_write(TLS_BASE + 0x28, CANARY.to_bytes(8, "little"))

    def run(self, start, regs=None, memory=(), stop_pcs=(), transfer_pc=None, region=None, max_insns=20_000,
            interventions=None, record_reads=False, record_trace=0, thumb=False):
        """One case from a fresh state. ``regs``: name -> value; ``memory``:
        ``[(va, bytes)]`` written after reset (stack slots, inputs);
        ``interventions``: pc -> {reg: value} applied when that pc is reached."""
        u, uc = self.u, self.uc
        self.reset()
        for name in self.regmap:
            if name not in (self.pc_reg,):
                uc.reg_write(self.regmap[name], 0)
        uc.reg_write(self.regmap[self.sp_reg], self.stack_top)
        for name, value in (regs or {}).items():
            uc.reg_write(self.regmap[name], value & ((1 << (8 * self.width)) - 1))
        for va, data in memory:
            uc.mem_write(va, data)
        res = RunResult(stop_reason="limit")
        stops = set(stop_pcs)
        pending = {"after": False}
        interventions = interventions or {}

        def on_code(uc_, address, size, _):
            if pending["after"]:
                res.transfer = (transfer_pc, address)
                res.stop_reason, res.stop_pc = "after_transfer", address
                uc_.emu_stop()
                return
            if address in stops:
                res.stop_reason, res.stop_pc = "stop_pc", address
                uc_.emu_stop()
                return
            if region is not None and not (region[0] <= address < region[1]):
                res.stop_reason, res.stop_pc = "left_region", address
                uc_.emu_stop()
                return
            res.executed += 1
            if record_trace and len(res.trace) < record_trace:
                res.trace.append(address)
            for name, value in (interventions.get(address) or {}).items():
                uc_.reg_write(self.regmap[name], value)
                res.interventions.append({"pc": hex(address), "set": name, "value": hex(value)})
            if address == transfer_pc:
                pending["after"] = True

        def on_read(uc_, access, address, size, value, _):
            if len(res.reads) < 4096:
                pc = uc_.reg_read(self.regmap[self.pc_reg])
                data = bytes(uc_.mem_read(address, size))
                res.reads.append((pc, address, size, int.from_bytes(data, self.image.endian)))

        hooks = [uc.hook_add(u.UC_HOOK_CODE, on_code)]
        if record_reads:
            hooks.append(uc.hook_add(u.UC_HOOK_MEM_READ, on_read))
        begin = start | 1 if thumb else start
        try:
            uc.emu_start(begin, 0xFFFFFFFFFFFFFFFF if self.width == 8 else 0xFFFFFFFF, count=max_insns + 1)
        except u.UcError as e:
            code = e.errno
            if code in (u.UC_ERR_READ_UNMAPPED, u.UC_ERR_WRITE_UNMAPPED, u.UC_ERR_FETCH_UNMAPPED):
                res.stop_reason = "unmapped"
            elif code in (u.UC_ERR_INSN_INVALID, u.UC_ERR_EXCEPTION):
                res.stop_reason = "trap"
            else:
                res.stop_reason = "runner_error"
            res.error = str(e)
            res.stop_pc = uc.reg_read(self.regmap[self.pc_reg])
        finally:
            for h in hooks:
                uc.hook_del(h)
        if res.stop_reason == "limit" and res.executed <= max_insns and res.transfer is None:
            # emu_start returned normally: the count ran out or execution ended
            res.stop_pc = uc.reg_read(self.regmap[self.pc_reg])
        res.regs = {name: uc.reg_read(rid) for name, rid in self.regmap.items()}
        return res

    @staticmethod
    def sentinel(i):
        """A distinct mapped stop address (a fake return address)."""
        return SENTINEL_BASE + 16 * i

    def is_stack(self, va):
        return STACK_BASE <= va < STACK_BASE + STACK_SIZE

    def read(self, va, size):
        return bytes(self.uc.mem_read(va, size))

"""Shared by the Ghidra plugins (in the `xbin-ghidra` base image at
/opt/xbin_ghidra, on PYTHONPATH).

Ghidra loads a position-independent ELF at 0x100000, not at its link-time
base; xbin keys every result by link-time addresses, so every address that
leaves a worker goes through ``Program.addr`` (and every address coming in
through ``Program.at``).

    with ghidra_helpers.program(path) as prog:      # imported and auto-analysed
        for func in prog.functions():
            res = prog.decompile(func)
"""
import contextlib
import logging
import tempfile
import warnings

# PyGhidra logs a traceback per Java class it cannot customise at start-up;
# harmless, and it buries the worker's own output.
logging.getLogger("pyghidra").setLevel(logging.CRITICAL)


def _elf_header(path):
    """``(linked base, entry)`` of an ELF file, or ``None`` for other formats."""
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        if f.read(4) != b"\x7fELF":
            return None
        f.seek(0)
        elf = ELFFile(f)
        loads = [seg["p_vaddr"] for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
        return (min(loads) if loads else 0), elf.header["e_entry"]


class Program:
    """An analysed Ghidra program and address translation to link-time."""

    def __init__(self, flat, path):
        self.flat = flat
        self.program = flat.getCurrentProgram()
        self.listing = self.program.getListing()
        self.fm = self.program.getFunctionManager()
        self.delta = self._delta(path)
        self._ifc = None

    def _delta(self, path):
        """How far Ghidra moved the image. Only ELF is rebased (PE and Mach-O
        load at their own image base); confirm with the entry point."""
        header = _elf_header(path)
        if header is None:
            return 0
        linked, entry = header
        delta = self.program.getImageBase().getOffset() - linked
        for d in (delta, 0, self.program.getImageBase().getOffset()):
            if self.fm.getFunctionAt(self.flat.toAddr(entry + d)) is not None:
                return d
        return delta

    def addr(self, address):
        """A Ghidra ``Address`` (or int offset) as the canonical link-time string."""
        offset = address if isinstance(address, int) else address.getOffset()
        return hex(offset - self.delta)

    def at(self, link_addr):
        """A link-time address (int or 0x-string) as a Ghidra ``Address``."""
        value = int(link_addr, 16) if isinstance(link_addr, str) else int(link_addr)
        return self.flat.toAddr(value + self.delta)

    def functions(self):
        """This binary's own functions: no externals, no thunks (an import's
        PLT stub is the import's, not code of this binary)."""
        for func in self.fm.getFunctions(True):
            if func.isExternal() or func.isThunk():
                continue
            yield func

    def function_at(self, link_addr, create=True):
        """The function starting exactly at ``link_addr``; with ``create``,
        disassemble and define one there if Ghidra's analysis did not."""
        address = self.at(link_addr)
        func = self.fm.getFunctionAt(address)
        if func is None and create:
            tx = self.program.startTransaction("xbin: define function")
            try:
                self.flat.disassemble(address)
                func = self.flat.createFunction(address, None)
            finally:
                self.program.endTransaction(tx, True)
        return func

    def decompile(self, func, timeout=60):
        """``DecompileResults`` for ``func``, or ``None`` if decompilation failed."""
        if self._ifc is None:
            from ghidra.app.decompiler import DecompInterface
            self._ifc = DecompInterface()
            self._ifc.openProgram(self.program)
        from ghidra.util.task import ConsoleTaskMonitor
        res = self._ifc.decompileFunction(func, timeout, ConsoleTaskMonitor())
        return res if res is not None and res.decompileCompleted() else None

    def signature_source(self, func):
        """Where a function's signature comes from: ``library`` when Ghidra
        applied a declared one, else ``decompiler``. A declared signature may
        come from the binary's DWARF or from Ghidra's own signature archives
        (matched by name alone, so a CRT ``_init`` can get an unrelated
        library's prototype); Ghidra does not record which, so it is never
        claimed as ``debug_info``."""
        from ghidra.program.model.symbol import SourceType
        if func.getSignatureSource() in (SourceType.IMPORTED, SourceType.USER_DEFINED):
            return "library"
        return "decompiler"

    def is_code(self, address):
        """Is ``address`` in an executable block of the binary itself (not
        Ghidra's EXTERNAL block of import placeholders)?"""
        block = self.program.getMemory().getBlock(address)
        return block is not None and block.isExecute() and block.getName() != "EXTERNAL"

    def close(self):
        if self._ifc is not None:
            self._ifc.dispose()


@contextlib.contextmanager
def program(path, analyze=True):
    """Import ``path`` into a throwaway Ghidra project, auto-analyse it, and
    yield a ``Program``."""
    import pyghidra
    if not pyghidra.started():
        pyghidra.start()
    with tempfile.TemporaryDirectory() as tmp, warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        with pyghidra.open_program(path, project_location=tmp, project_name="xbin", analyze=analyze) as flat:
            prog = Program(flat, path)
            try:
                yield prog
            finally:
                prog.close()


def storage_location(storage):
    """A Ghidra ``VariableStorage`` in xbin's location notation:
    ``register:rdi``, ``stack:+8``; ``None`` when it is not one place."""
    try:
        if storage.isRegisterStorage():
            return "register:" + storage.getRegister().getName().lower()
        if storage.isStackStorage():
            off = storage.getStackOffset()
            return f"stack:{'+' if off >= 0 else '-'}{abs(off):#x}"
    except Exception:
        pass
    return None

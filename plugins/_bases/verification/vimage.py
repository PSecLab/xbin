"""Image access for verifiers: the original bytes at link-time addresses.

``Image.open(path)`` reads an ELF (32/64-bit, little or big endian) through
pyelftools; ``Image.raw(...)`` builds one from explicit regions (fixtures and
raw firmware with a declared map). Reads never invent bytes: an address with
no uniquely defined mapping is an ``UnknownRead``, zero-fill exists only in a
loaded segment's zero-filled tail, and permissions are the file's declarations.

Addresses are link-time virtual addresses, the convention of every xbin
standard: a PIE is read at its file addresses (base 0), never at a guessed
runtime base.
"""
import hashlib
import struct
from dataclasses import dataclass, field

ARCH_OF_MACHINE = {"EM_X86_64": "x86_64", "EM_386": "x86", "EM_ARM": "arm", "EM_AARCH64": "aarch64",
                   "EM_MIPS": "mips", "EM_PPC": "ppc", "EM_PPC64": "ppc64", "EM_RISCV": "riscv"}


class UnknownRead(Exception):
    """The requested bytes have no uniquely defined mapping."""


@dataclass
class Region:
    start: int
    size: int                 # memory size
    file_offset: int          # -1: not file-backed
    file_size: int            # file-backed prefix length
    read: bool = True
    write: bool = False
    execute: bool = False
    name: str = ""
    provenance: str = "declared"

    @property
    def end(self):
        return self.start + self.size

    def contains(self, va, size=1):
        return self.start <= va and va + size <= self.end


@dataclass
class Image:
    path: str
    arch: str
    bits: int
    endian: str                       # "little" | "big"
    regions: list
    data: bytes
    entry: int = 0
    kind: str = "elf"                 # elf | raw
    pie: bool = False
    sections: list = field(default_factory=list)   # (name, start, size, flags)
    relative_relocs: dict = field(default_factory=dict)   # va -> value (applied RELATIVE relocations)
    symbols: list = field(default_factory=list)    # (name, value, size, type, bind, shndx)
    digest: str = ""

    # ---------------------------------------------------------------- open --
    @classmethod
    def open(cls, path):
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
        with open(path, "rb") as fh:
            data = fh.read()
        import io
        elf = ELFFile(io.BytesIO(data))
        arch = ARCH_OF_MACHINE.get(elf["e_machine"], str(elf["e_machine"]).lower())
        regions = []
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD" or seg["p_memsz"] == 0:
                continue
            flags = seg["p_flags"]
            regions.append(Region(start=seg["p_vaddr"], size=seg["p_memsz"], file_offset=seg["p_offset"],
                                  file_size=seg["p_filesz"], read=bool(flags & 4), write=bool(flags & 2),
                                  execute=bool(flags & 1), name=f"PT_LOAD@{seg['p_vaddr']:#x}",
                                  provenance="ELF program header"))
        sections, symbols, relative = [], [], {}
        for sec in elf.iter_sections():
            if sec["sh_addr"] and sec["sh_flags"] & 2:      # SHF_ALLOC
                sections.append((sec.name, sec["sh_addr"], sec["sh_size"], sec["sh_flags"]))
            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    if sym.name:
                        symbols.append((sym.name, sym["st_value"], sym["st_size"], sym["st_info"]["type"],
                                        sym["st_info"]["bind"], sym["st_shndx"]))
            if isinstance(sec, RelocationSection) and sec.is_RELA():
                for rel in sec.iter_relocations():
                    rtype = rel["r_info_type"]
                    # R_X86_64_RELATIVE (8), R_AARCH64_RELATIVE (1027): value = base + addend, base 0
                    if (arch == "x86_64" and rtype == 8) or (arch == "aarch64" and rtype == 1027):
                        relative[rel["r_offset"]] = rel["r_addend"]
        img = cls(path=path, arch=arch, bits=elf.elfclass, endian="little" if elf.little_endian else "big",
                  regions=regions, data=data, entry=elf["e_entry"], kind="elf",
                  pie=elf["e_type"] == "ET_DYN", sections=sections, relative_relocs=relative, symbols=symbols)
        img.digest = hashlib.sha256(data).hexdigest()
        return img

    @classmethod
    def raw(cls, regions, arch="x86_64", bits=64, endian="little", entry=0, path="<raw>"):
        """An image from ``[(va, bytes, perms)]`` (perms like ``"rx"``)."""
        blob, out = b"", []
        for va, chunk, perms in regions:
            out.append(Region(start=va, size=len(chunk), file_offset=len(blob), file_size=len(chunk),
                              read="r" in perms, write="w" in perms, execute="x" in perms,
                              name=f"raw@{va:#x}", provenance="declared raw map"))
            blob += chunk
        img = cls(path=path, arch=arch, bits=bits, endian=endian, regions=out, data=blob, entry=entry, kind="raw")
        img.digest = hashlib.sha256(blob + repr([(r.start, r.size, r.file_offset) for r in out]).encode()).hexdigest()
        return img

    # ---------------------------------------------------------------- read --
    def region_of(self, va, size=1):
        hits = [r for r in self.regions if r.contains(va, size)]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise UnknownRead(f"{va:#x}: overlapping mappings")
        return None

    def read(self, va, size):
        """``size`` bytes at ``va``; raises UnknownRead. A read may cross
        regions only if every byte is uniquely mapped."""
        if va < 0 or size < 0 or va + size > (1 << self.bits):
            raise UnknownRead(f"{va:#x}+{size}: outside the address space")
        out = bytearray()
        cur, left = va, size
        while left:
            r = self.region_of(cur)
            if r is None:
                raise UnknownRead(f"{cur:#x}: not mapped")
            n = min(left, r.end - cur)
            off = cur - r.start
            backed = max(0, min(n, r.file_size - off))
            if backed:
                start = r.file_offset + off
                if start + backed > len(self.data):
                    raise UnknownRead(f"{cur:#x}: past the end of the file")
                out += self.data[start:start + backed]
            out += bytes(n - backed)          # the segment's zero-filled tail
            cur += n
            left -= n
        if self.relative_relocs:
            import bisect
            if getattr(self, "_rel_slots", None) is None:
                self._rel_slots = sorted(self.relative_relocs)
            width = self.bits // 8
            i = bisect.bisect_left(self._rel_slots, va - width + 1)
            while i < len(self._rel_slots) and self._rel_slots[i] < va + size:
                slot = self._rel_slots[i]
                packed = (self.relative_relocs[slot] & ((1 << self.bits) - 1)).to_bytes(width, self.endian)
                for j in range(width):
                    if va <= slot + j < va + size:
                        out[slot + j - va] = packed[j]
                i += 1
        return bytes(out)

    def try_read(self, va, size):
        try:
            return self.read(va, size)
        except UnknownRead:
            return None

    def read_uint(self, va, size, signed=False):
        return int.from_bytes(self.read(va, size), self.endian, signed=signed)

    def is_executable(self, va):
        r = self.region_of(va)
        return bool(r and r.execute)

    def is_writable(self, va):
        r = self.region_of(va)
        return bool(r and r.write)

    def is_immutable(self, va, size=1):
        """Mapped, file-declared read-only bytes (code, read-only data)."""
        try:
            r = self.region_of(va, size)
        except UnknownRead:
            return False
        return bool(r and not r.write)

    def section_of(self, va):
        for name, start, size, _ in self.sections:
            if start <= va < start + size:
                return name
        return None

    def symbol_at(self, va):
        for name, value, size, typ, bind, shndx in self.symbols:
            if value == va and typ in ("STT_FUNC", "STT_NOTYPE") and shndx != "SHN_UNDEF":
                return name
        return None

    def context(self):
        """The interpretation this image is read under, for receipts."""
        return {"format": self.kind, "arch": self.arch, "bits": self.bits, "endian": self.endian,
                "addresses": "link-time-va", "pie": self.pie, "image_sha256": self.digest,
                "relative_relocations_applied": len(self.relative_relocs)}

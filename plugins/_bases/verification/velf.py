"""Exact ELF metadata for verifiers: what the loader and linker will read.

``ElfFacts(path)`` parses once and exposes:

* ``imports``: ``{name: {"kind", "version", "library", "slots", "plt", "weak"}}``
  -- undefined dynamic symbols; ``slots`` are the GOT/relocation addresses
  that refer to them; ``plt`` the PLT/``.plt.sec`` stub when one jumps
  through a slot; ``library`` comes from the version-needed entry (the only
  place ELF binds a symbol to a library);
* ``exports``: ``{name: [{"address", "kind", "size", "bind", "table"}]}`` --
  defined GLOBAL/WEAK FUNC/OBJECT/IFUNC symbols in ``.dynsym`` and ``.symtab``;
* ``symbols_at``: ``{address: [names]}`` of defined function symbols (any
  binding) -- exact metadata for naming checks;
* header facts: ``type``, ``entry``, ``interp``, ``needed``, ``flags``,
  ``flags_1``, ``bind_now``, ``segments`` (type, flags), ``sections``,
  ``comment`` (the ``.comment`` strings), ``notes`` (ABI tag, build id),
  ``osabi``.
"""
from dataclasses import dataclass, field


@dataclass
class ElfFacts:
    path: str
    imports: dict = field(default_factory=dict)
    exports: dict = field(default_factory=dict)
    symbols_at: dict = field(default_factory=dict)
    type: str = ""
    machine: str = ""
    entry: int = 0
    interp: str = None
    needed: list = field(default_factory=list)
    flags: int = 0
    flags_1: int = 0
    bind_now: bool = False
    segments: list = field(default_factory=list)
    sections: dict = field(default_factory=dict)
    comment: list = field(default_factory=list)
    notes: dict = field(default_factory=dict)
    osabi: str = ""
    has_dynsym: bool = False
    has_symtab: bool = False

    @classmethod
    def open(cls, path):
        from elftools.elf.dynamic import DynamicSection
        from elftools.elf.elffile import ELFFile
        from elftools.elf.gnuversions import GNUVerNeedSection, GNUVerSymSection
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import NoteSection, SymbolTableSection
        out = cls(path=path)
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            out.type, out.machine, out.entry = elf["e_type"], elf["e_machine"], elf["e_entry"]
            out.osabi = elf["e_ident"]["EI_OSABI"]
            for seg in elf.iter_segments():
                out.segments.append({"type": seg["p_type"], "flags": seg["p_flags"], "vaddr": seg["p_vaddr"],
                                     "memsz": seg["p_memsz"]})
                if seg["p_type"] == "PT_INTERP":
                    out.interp = seg.get_interp_name()
            versions, verneed_lib = {}, {}
            for sec in elf.iter_sections():
                out.sections[sec.name] = {"addr": sec["sh_addr"], "size": sec["sh_size"], "type": sec["sh_type"],
                                          "flags": sec["sh_flags"]}
                if isinstance(sec, GNUVerNeedSection):
                    for verneed, auxs in sec.iter_versions():
                        for aux in auxs:
                            verneed_lib[aux["vna_other"]] = (aux.name, verneed.name)
                if isinstance(sec, DynamicSection):
                    for tag in sec.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            out.needed.append(tag.needed)
                        elif tag.entry.d_tag == "DT_FLAGS":
                            out.flags = tag.entry.d_val
                        elif tag.entry.d_tag == "DT_FLAGS_1":
                            out.flags_1 = tag.entry.d_val
                        elif tag.entry.d_tag == "DT_BIND_NOW":
                            out.bind_now = True
                if isinstance(sec, NoteSection):
                    for note in sec.iter_notes():
                        if note["n_type"] == "NT_GNU_ABI_TAG":
                            out.notes["abi_tag"] = note["n_desc"].get("abi_os")
                        elif note["n_type"] == "NT_GNU_BUILD_ID":
                            out.notes["build_id"] = note["n_desc"]
                if sec.name == ".comment":
                    out.comment = [s.decode("utf-8", "replace") for s in sec.data().split(b"\0") if s]
            out.bind_now = out.bind_now or bool(out.flags & 0x8) or bool(out.flags_1 & 0x1)
            versym = None
            for sec in elf.iter_sections():
                if isinstance(sec, GNUVerSymSection):
                    versym = sec
            dynsym = elf.get_section_by_name(".dynsym")
            if isinstance(dynsym, SymbolTableSection):
                out.has_dynsym = True
                for i, sym in enumerate(dynsym.iter_symbols()):
                    if not sym.name:
                        continue
                    typ, bind, shndx = sym["st_info"]["type"], sym["st_info"]["bind"], sym["st_shndx"]
                    if shndx == "SHN_UNDEF":
                        ver = lib = None
                        if versym is not None:
                            ndx = versym.get_symbol(i)["ndx"]
                            if isinstance(ndx, int) and ndx in verneed_lib:
                                ver, lib = verneed_lib[ndx]
                        out.imports[sym.name] = {"kind": "data" if typ == "STT_OBJECT" else "function",
                                                 "type": typ, "version": ver, "library": lib, "slots": [],
                                                 "plt": None, "weak": bind == "STB_WEAK", "index": i}
                    else:
                        out._export(sym, "dynsym")
            symtab = elf.get_section_by_name(".symtab")
            if isinstance(symtab, SymbolTableSection):
                out.has_symtab = True
                for sym in symtab.iter_symbols():
                    if sym.name and sym["st_shndx"] != "SHN_UNDEF":
                        out._export(sym, "symtab")
            by_index = {v["index"]: k for k, v in out.imports.items()}
            for sec in elf.iter_sections():
                if isinstance(sec, RelocationSection) and sec["sh_link"] and \
                        elf.get_section(sec["sh_link"]).name == ".dynsym":
                    for rel in sec.iter_relocations():
                        name = by_index.get(rel["r_info_sym"])
                        if name:
                            out.imports[name]["slots"].append(rel["r_offset"])
        return out

    def _export(self, sym, table):
        typ, bind = sym["st_info"]["type"], sym["st_info"]["bind"]
        if typ in ("STT_FUNC", "STT_GNU_IFUNC"):
            self.symbols_at.setdefault(sym["st_value"], [])
            if sym.name not in self.symbols_at[sym["st_value"]]:
                self.symbols_at[sym["st_value"]].append(sym.name)
        if bind in ("STB_GLOBAL", "STB_WEAK") and typ in ("STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC", "STT_TLS"):
            rows = self.exports.setdefault(sym.name, [])
            row = {"address": sym["st_value"], "kind": "data" if typ in ("STT_OBJECT", "STT_TLS") else "function",
                   "size": sym["st_size"], "bind": bind, "table": table}
            if not any(r["address"] == row["address"] for r in rows):
                rows.append(row)

    def resolve_plt(self, decoder):
        """Each import's PLT stub: the 16-byte entry of ``.plt.sec``/``.plt``
        holding a ``jmp [rip+X]`` whose slot is the import's relocation
        address (x86)."""
        slot_to_name = {s: n for n, v in self.imports.items() for s in v["slots"]}
        for name in (".plt.sec", ".plt"):
            sec = self.sections.get(name)
            if not sec or not sec["addr"]:
                continue
            va, end = sec["addr"], sec["addr"] + sec["size"]
            while va < end:
                insn = decoder.decode(va)
                if insn is None:
                    va += 1
                    continue
                op = insn.ops[0] if insn.ops else None
                if insn.mnemonic == "jmp" and op is not None and op.kind == "mem" and op.base == "rip":
                    owner = slot_to_name.get(insn.next + op.disp)
                    if owner and self.imports[owner]["plt"] is None:
                        self.imports[owner]["plt"] = va - (va - sec["addr"]) % 16
                va = insn.next
        return self

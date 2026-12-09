"""Shared by the LIEF plugins (in the `xbin-lief` base image at /opt/xbin_lief,
on PYTHONPATH): one parse of ELF, PE or Mach-O, at link-time addresses.

LIEF reports ELF and Mach-O addresses as link-time virtual addresses already;
PE symbols and import slots come as RVAs, which ``va`` turns into addresses
(ImageBase + RVA, xbin's standard for PE).
"""
import re

import lief

lief.logging.disable()


class Parsed:
    def __init__(self, path):
        self.path = path
        self.bin = lief.parse(path)
        if self.bin is None:
            raise ValueError(f"LIEF cannot parse {path}")
        self.format = ("elf" if isinstance(self.bin, lief.ELF.Binary) else
                       "pe" if isinstance(self.bin, lief.PE.Binary) else
                       "macho" if isinstance(self.bin, lief.MachO.Binary) else "unknown")

    def va(self, rva):
        """A PE RVA as an address; other formats' values are addresses already."""
        return rva + self.bin.imagebase if self.format == "pe" else rva

    # -- symbols ------------------------------------------------------------- #
    def defined_globals(self):
        """``[(name, address, kind)]``: the functions and data objects this
        binary defines for others -- ELF global/weak defined symbols (both
        tables), the PE export directory, Mach-O exported symbols."""
        out = {}
        if self.format == "elf":
            for sym in self.bin.exported_symbols:
                kind = {"FUNC": "function", "OBJECT": "data"}.get(str(sym.type).split(".")[-1])
                if kind and sym.value:
                    out.setdefault(_unversioned(sym.name), (sym.value, kind, sym.size))
        elif self.format == "pe" and self.bin.has_exports:
            for e in self.bin.get_export().entries:
                if e.name and not e.is_forwarded:
                    out.setdefault(e.name, (self.va(e.address), "function", 0))
        elif self.format == "macho":
            for sym in self.bin.exported_symbols:
                name = sym.name[1:] if sym.name.startswith("_") else sym.name
                out.setdefault(name, (sym.value, "function", 0))
        return [(n, a, k, s) for n, (a, k, s) in sorted(out.items())]

    def imports(self):
        """``[{name, library?, kind?, address?, version?, ordinal?}]``."""
        out = {}
        if self.format == "elf":
            libs = {}
            for req in self.bin.symbols_version_requirement:
                for aux in req.get_auxiliary_symbols():
                    libs[aux.name] = req.name
            slots = {}
            for rel in list(self.bin.pltgot_relocations) + list(self.bin.dynamic_relocations):
                if rel.has_symbol and rel.symbol.name:
                    slots.setdefault(_unversioned(rel.symbol.name), rel.address)
            # Every undefined dynamic symbol: LIEF's own imported_symbols leaves out
            # untyped weak references (__gmon_start__), which the loader still resolves.
            for sym in self.bin.dynamic_symbols:
                if sym.shndx != 0:
                    continue
                name = _unversioned(sym.name)
                if not name or name in out:
                    continue
                entry = {"name": name}
                version = None
                if sym.has_version and sym.symbol_version.has_auxiliary_version:
                    version = sym.symbol_version.symbol_version_auxiliary.name
                elif "@" in sym.name:
                    version = sym.name.split("@")[-1]
                if version:
                    entry["version"] = version
                    if version in libs:
                        entry["library"] = libs[version]
                if sym.is_function:
                    entry["kind"] = "function"
                elif sym.is_variable:
                    entry["kind"] = "data"
                if name in slots:
                    entry["address"] = hex(slots[name])
                out[name] = entry
        elif self.format == "pe":
            for lib in self.bin.imports:
                for e in lib.entries:
                    name = e.name if not e.is_ordinal else f"{lib.name.lower()}#{e.ordinal}"
                    entry = {"name": name, "library": lib.name.lower(), "kind": "function",
                             "address": hex(self.va(e.iat_address))}
                    if e.is_ordinal:
                        entry["ordinal"] = e.ordinal
                    out.setdefault(name, entry)
        elif self.format == "macho":
            for sym in self.bin.imported_symbols:
                name = sym.name[1:] if sym.name.startswith("_") else sym.name
                entry = {"name": name, "kind": "function"}
                if sym.has_binding_info and sym.binding_info.has_library:
                    entry["library"] = sym.binding_info.library.name
                out.setdefault(name, entry)
        return list(out.values())

    # -- strings ------------------------------------------------------------- #
    def data_sections(self):
        """``[(name, address, bytes)]`` of the sections that hold constant and
        initialised data, where string literals live."""
        out = []
        for sec in self.bin.sections:
            name = sec.name
            if self.format == "elf":
                keep = name.startswith(".rodata") or name in (".data", ".data.rel.ro")
                addr = sec.virtual_address
            elif self.format == "pe":
                keep = name in (".rdata", ".data")
                addr = self.va(sec.virtual_address)
            else:
                keep = name in ("__cstring", "__const", "__data", "__ustring")
                addr = sec.virtual_address
            if keep and sec.size:
                out.append((name, addr, bytes(sec.content)))
        return out

    def strings(self, min_length=4):
        """``[(address, value, encoding, section)]``: NUL-terminated printable
        runs of at least ``min_length`` characters, as ASCII/UTF-8 and UTF-16LE."""
        found = []
        for name, base, data in self.data_sections():
            for m in _ASCII.finditer(data):
                raw = m.group(1)
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if len(text) >= min_length:
                    found.append((base + m.start(1), text, "ascii" if text.isascii() else "utf8", name))
            for m in _UTF16.finditer(data):
                if m.start(1) % 2:
                    continue
                text = m.group(1).decode("utf-16le")
                if len(text) >= min_length:
                    found.append((base + m.start(1), text, "utf16le", name))
        return found


# A run starts after a NUL (or at the section start) and ends at a NUL: the
# whole literal, so two tools report it at the same address.
_ASCII = re.compile(rb"(?:(?<=\x00)|^)((?:[\x20-\x7e\t\n\r]|[\xc2-\xf4][\x80-\xbf]{1,3})+)\x00")
_UTF16 = re.compile(rb"(?:(?<=\x00\x00)|^)((?:[\x20-\x7e\t\n\r]\x00){2,})\x00\x00")


def _unversioned(name):
    return re.sub(r"@{1,2}[A-Za-z][\w.]*$", "", name or "")

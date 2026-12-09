"""What kind of binary a file is: container format and instruction set.

The planner matches these facts against what each plugin declares it can
analyse (``accepts`` in ``xbin-plugin.toml``). Only the file header is read; the
vocabulary is generic -- formats and architectures, never tools.

``identify(path)`` returns ``{"format", "arch", "bits", "endian"}``:

* ``format``: ``elf`` | ``pe`` | ``macho`` | ``raw`` (anything else, e.g. a flash dump)
* ``arch``: ``arm`` | ``aarch64`` | ``x86`` | ``x86_64`` | ``mips`` | ``riscv`` |
  ``powerpc`` | ``powerpc64`` | ``multi`` (a fat Mach-O) | ``unknown``
* ``bits``: 32 | 64 | None; ``endian``: ``little`` | ``big`` | None
"""
import struct

FORMATS = ("elf", "pe", "macho", "raw")
ARCHES = ("arm", "aarch64", "x86", "x86_64", "mips", "riscv", "powerpc", "powerpc64", "multi", "unknown")

_ELF_MACHINES = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips", 10: "mips",
                 243: "riscv", 20: "powerpc", 21: "powerpc64"}
_PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0x1C2: "arm", 0x1C4: "arm",
                0xAA64: "aarch64", 0x5032: "riscv", 0x5064: "riscv"}
_MACHO_CPUS = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "aarch64",
               18: "powerpc", 0x01000012: "powerpc64"}


def unknown():
    return {"format": "raw", "arch": "unknown", "bits": None, "endian": None}


def identify_bytes(head):
    """Facts from the first bytes of a file (4 KiB is plenty)."""
    facts = unknown()
    if head[:4] == b"\x7fELF" and len(head) >= 20:
        bits = {1: 32, 2: 64}.get(head[4])
        endian = {1: "little", 2: "big"}.get(head[5])
        machine = struct.unpack((">" if endian == "big" else "<") + "H", head[18:20])[0]
        arch = _ELF_MACHINES.get(machine, "unknown")   # one name per family; bits says which
        return {"format": "elf", "arch": arch, "bits": bits, "endian": endian}
    if head[:2] == b"MZ" and len(head) >= 0x40:
        pe = struct.unpack("<I", head[0x3C:0x40])[0]
        if head[pe:pe + 4] == b"PE\0\0" and len(head) >= pe + 6:
            machine = struct.unpack("<H", head[pe + 4:pe + 6])[0]
            arch = _PE_MACHINES.get(machine, "unknown")
            bits = 64 if arch in ("x86_64", "aarch64") else 32 if arch != "unknown" else None
            return {"format": "pe", "arch": arch, "bits": bits, "endian": "little"}
        return facts
    magic = head[:4]
    if magic in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") and len(head) >= 8:
        endian = "big" if magic[0] == 0xFE else "little"
        cpu = struct.unpack((">" if endian == "big" else "<") + "I", head[4:8])[0]
        bits = 64 if magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") else 32
        return {"format": "macho", "arch": _MACHO_CPUS.get(cpu, "unknown"), "bits": bits, "endian": endian}
    if magic == b"\xca\xfe\xba\xbe" and len(head) >= 8 and struct.unpack(">I", head[4:8])[0] < 40:
        return {"format": "macho", "arch": "multi", "bits": None, "endian": None}   # fat (not Java: few arches)
    return facts


def identify(path):
    try:
        with open(path, "rb") as f:
            return identify_bytes(f.read(4096))
    except OSError:
        return unknown()

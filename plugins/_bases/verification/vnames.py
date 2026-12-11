"""Symbol-name checks for ``symbol_matching`` and ``signature_matching``.

The binary's own symbol tables (``.symtab`` and ``.dynsym``) name the
function at an address exactly, and a PLT stub is named by the import its
relocation binds (x86); every function symbol at the address is an
alias, and any alias is an acceptable name. Names compare without an ELF
version suffix.

``symbol_matching`` -- ``symbols.name`` (claim: ``known_function``)
    PASS when the name is one of the address's function symbols; FAIL when
    the address has function symbols and none is the name (the witness lists
    them, and where the claimed name is defined if it is). ABSTAIN when the
    binary records no function symbol at the address (``NO_SYMBOL``: e.g.
    stripped), or when a C++ mangled symbol is compared with a plain name
    (``MANGLING_UNCOMPARED``: no demangler).

``signature_matching`` -- ``signatures.name`` (claim: ``known_function``)
    Signature matching names the *library function* code came from; the
    authoritative check would compare against the reference the match was
    made from, which no verifier here holds (``REFERENCE_UNAVAILABLE``).
    When the binary keeps its own symbols they are evidence: an alias
    matching supports; none matching contradicts only conditionally (a
    library function can be linked under a wrapper's or a variant's name,
    e.g. ``__memcpy_avx_unaligned`` for ``memcpy``).
"""
from vcheck import open_binary
from velf import ElfFacts
from vreceipt import Clock, abstain, receipt

VERSION = "1"


def _bare(n):
    return str(n or "").split("@")[0].strip()


def check_name(f, va, candidates, category="symbol_matching"):
    clock = Clock()
    sig = category == "signature_matching"
    check = "signatures.name" if sig else "symbols.name"
    prop = ("the binary's own symbols agree with the known function" if sig else
            "the function's symbol is this name")
    prov = {"format": "elf", "tables": [t for t, ok in ((".symtab", f.has_symtab), (".dynsym", f.has_dynsym)) if ok]}
    names = sorted({_bare(n) for n in f.symbols_at.get(va, [])})
    stub = next((n for n, v in f.imports.items() if v.get("plt") == va), None)
    if stub and stub not in names:
        names.append(stub)            # a PLT stub is named by its import's relocation
        prov = dict(prov, tables=prov["tables"] + ["relocations (PLT)"])
    out = []
    for hid, data in candidates:
        want = _bare((data or {}).get("known_function"))
        common = dict(provenance=prov, inputs={"address": va, "known_function": want, "binary": f.path})
        if not names:
            reason = ("REFERENCE_UNAVAILABLE", "no reference signature set is available to this verifier, and the "
                                               "binary names nothing here") if sig else \
                ("NO_SYMBOL", f"the binary records no function symbol at {va:#x}"
                              + (" (it is stripped)" if not f.has_symtab else ""))
            out.append((hid, "ABSTAIN", abstain(check, VERSION, prop, *reason, method="metadata_exact", **common)))
            continue
        if want in names:
            out.append((hid, "PASS", receipt(
                check, VERSION, prop, "metadata_exact", "support",
                f"{va:#x} is named `{want}` in the binary's symbol table"
                + (f" (aliases: {', '.join(n for n in names if n != want)})" if len(names) > 1 else ""),
                "SYMBOL_MATCHES", witness={"symbols": names}, **common)))
            continue
        if not want.startswith("_Z") and all(n.startswith("_Z") for n in names):
            out.append((hid, "ABSTAIN", abstain(check, VERSION, prop, "MANGLING_UNCOMPARED",
                                                f"{va:#x} has only mangled names ({names[0]}); no demangler here",
                                                method="metadata_exact", **common)))
            continue
        elsewhere = [hex(r["address"]) for r in f.exports.get(want, [])] or \
            sorted(hex(a) for a, ns in f.symbols_at.items() if want in {_bare(n) for n in ns})
        out.append((hid, "FAIL", receipt(
            check, VERSION, prop, "metadata" if sig else "metadata_exact", "contradiction",
            f"the binary names {va:#x} {', '.join(f'`{n}`' for n in names[:4])}, not `{want}`"
            + (f"; `{want}` is at {', '.join(elsewhere[:3])}" if elsewhere else ""),
            "SYMBOL_DIFFERS", conditional=sig,
            assumptions=["a library function keeps its own name when linked"] if sig else [],
            witness={"symbols": names, "claimed_elsewhere": elsewhere[:4]}, **common)))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


class NameValidator:
    """Verifier mixin: set ``CATEGORY`` to ``symbol_matching`` or ``signature_matching``."""
    CATEGORY = "symbol_matching"

    def __init__(self):
        self.facts = {}

    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        img, dec, _, problem = open_binary(task.binary_id, task.binary_path)
        check = "signatures.name" if self.CATEGORY == "signature_matching" else "symbols.name"
        if img is None or img.kind != "elf":
            r = abstain(check, VERSION, "the function's symbol is this name",
                        (problem or ("UNSUPPORTED_FORMAT",))[0], (problem or (0, "ELF only"))[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        if task.binary_id not in self.facts:
            f = ElfFacts.open(task.binary_path)
            if dec is not None and img.arch in ("x86_64", "x86"):
                f.resolve_plt(dec)
            self.facts = {task.binary_id: f}
        va = int(task.item_key, 16)
        if img.arch in ("arm", "thumb"):
            va &= ~1
        for hid, verdict, r in check_name(self.facts[task.binary_id], va,
                                          [(h["id"], h.get("data")) for h in hyps], self.CATEGORY):
            task.submit(hid, verdict, r)

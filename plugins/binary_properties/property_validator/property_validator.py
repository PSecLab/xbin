"""Binary-properties verifier: what the ELF headers and tables record.

Exact (``metadata_exact``; unconditional either way):

======== ==============================================================
entry    ``e_entry``
pie      ``DF_1_PIE``, or ``ET_DYN`` with an interpreter; ``ET_EXEC`` is not.
         A shared object (``ET_DYN``, no interpreter, no ``DF_1_PIE``) ABSTAINs.
nx       ``PT_GNU_STACK`` without ``PF_X``; ABSTAIN when the header is absent
         (the kernel's default then depends on architecture and version).
relro    ``PT_GNU_RELRO`` absent: none; with ``BIND_NOW``: full; else partial.
stripped no ``.symtab``.
static   no interpreter and no ``DT_NEEDED``; shared objects ABSTAIN.
debug_info  a ``.debug_info``/``.zdebug_info`` section.
======== ==============================================================

Symbol evidence (exact when the symbol is there; its absence is conditional):

* ``canary`` -- the binary imports or defines ``__stack_chk_fail``/``__stack_chk_guard``.
* ``fortify`` -- it imports a ``__*_chk`` function other than ``__stack_chk_fail``.

Without the symbol a ``true`` claim FAILs conditionally (assumption: checks are
reached through the dynamic symbol table, which a static or stripped static
binary need not keep), and a static binary ABSTAINs.

Descriptive (never unconditional): ``compiler`` against the ``.comment``
records (each object's compiler is recorded, so a clang binary also lists
GCC's crt files: a name found supports, a name missing contradicts only
conditionally); ``os`` against the GNU ABI tag note and ``EI_OSABI``.
``language`` and ``packer`` ABSTAIN (``NO_EXACT_SOURCE``).

PE and Mach-O ABSTAIN (``UNSUPPORTED_FORMAT``).
"""
import xbin

from vcheck import open_binary
from velf import ElfFacts
from vreceipt import Clock, abstain, receipt

CATEGORY = "binary_properties"
VERSION = "1"
COMPILERS = {"gcc": ("gcc",), "clang": ("clang",), "llvm": ("clang", "llvm"), "rustc": ("rustc",),
             "go": ("go",), "icc": ("intel",), "msvc": ("msvc",)}


def facts_value(f, prop):
    """``(value|None, how, conditional, reason_if_none)`` for ``prop``."""
    seg = {s["type"]: s for s in f.segments}
    dyn = f.type == "ET_DYN"
    shared_object = dyn and not f.interp and not f.flags_1 & 0x08000000
    if prop == "entry":
        return f.entry, f"e_entry is {f.entry:#x}", False, None
    if prop == "pie":
        if f.flags_1 & 0x08000000:
            return True, "DT_FLAGS_1 has DF_1_PIE", False, None
        if f.type == "ET_EXEC":
            return False, "e_type is ET_EXEC (fixed address)", False, None
        if dyn and f.interp:
            return True, "ET_DYN with a program interpreter", False, None
        return None, None, False, ("SHARED_OBJECT", "ET_DYN without an interpreter or DF_1_PIE: a shared object, "
                                                    "not an executable")
    if prop == "nx":
        if "PT_GNU_STACK" not in seg:
            return None, None, False, ("NO_GNU_STACK", "no PT_GNU_STACK: the stack's permission is the kernel's "
                                                       "default for this architecture and version")
        x = bool(seg["PT_GNU_STACK"]["flags"] & 1)
        return not x, f"PT_GNU_STACK is {'executable' if x else 'not executable'}", False, None
    if prop == "relro":
        if "PT_GNU_RELRO" not in seg:
            return "none", "no PT_GNU_RELRO", False, None
        return ("full", "PT_GNU_RELRO with BIND_NOW", False, None) if f.bind_now else \
            ("partial", "PT_GNU_RELRO without BIND_NOW", False, None)
    if prop == "stripped":
        return not f.has_symtab, ".symtab is " + ("present" if f.has_symtab else "absent"), False, None
    if prop == "static":
        if shared_object:
            return None, None, False, ("SHARED_OBJECT", "a shared object is neither a static nor a dynamic executable")
        st = not f.interp and not f.needed
        return st, ("no interpreter and no DT_NEEDED" if st else
                    f"interpreter {f.interp}" if f.interp else f"needs {', '.join(f.needed[:3])}"), False, None
    if prop == "debug_info":
        d = ".debug_info" in f.sections or ".zdebug_info" in f.sections
        return d, ".debug_info is " + ("present" if d else "absent"), False, None
    if prop in ("canary", "fortify"):
        names = set(f.imports) | set(f.exports)
        if prop == "canary":
            hit = sorted(n for n in names if n in ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local"))
        else:
            hit = sorted(n for n in f.imports if n.startswith("__") and n.endswith("_chk") and "stack_chk" not in n)
        if hit:
            return True, f"the binary {'imports' if hit[0] in f.imports else 'defines'} {', '.join(hit[:4])}", False, None
        if not f.interp and not f.needed:
            return None, None, False, ("STATIC_NO_SYMBOL", "a static binary need not keep the check's symbol")
        return False, f"no {'__stack_chk_*' if prop == 'canary' else '__*_chk'} symbol in the dynamic tables", \
            True, None
    if prop == "os":
        tag = f.notes.get("abi_tag")
        if tag:
            return tag.replace("ELF_NOTE_OS_", "").lower(), f"NT_GNU_ABI_TAG says {tag}", True, None
        osabi = {"ELFOSABI_LINUX": "linux", "ELFOSABI_FREEBSD": "freebsd", "ELFOSABI_NETBSD": "netbsd",
                 "ELFOSABI_OPENBSD": "openbsd", "ELFOSABI_SOLARIS": "solaris"}.get(f.osabi)
        if osabi:
            return osabi, f"EI_OSABI is {f.osabi}", True, None
        return None, None, False, ("NO_EXACT_SOURCE", "no ABI tag note and a generic EI_OSABI")
    return None, None, False, ("NO_EXACT_SOURCE", f"`{prop}` has no exact record in an ELF file")


def check_property(f, prop, candidates):
    clock = Clock()
    prop = str(prop).lower()
    check = f"properties.{prop}"
    statement = f"`{prop}` has the claimed value"
    prov = {"format": "elf", "path": f.path}
    out = []
    if prop == "compiler":
        rows = [c.lower() for c in f.comment]
        for hid, data in candidates:
            want = str((data or {}).get("value", "")).lower()
            if not rows:
                out.append((hid, "ABSTAIN", abstain(check, VERSION, statement, "NO_COMMENT",
                                                    "no .comment section records the compilers", provenance=prov)))
                continue
            keys = COMPILERS.get(want, (want,))
            hit = [c for c in rows if any(k and k in c for k in keys)]
            out.append((hid, "PASS" if hit else "FAIL", receipt(
                check, VERSION, statement, "metadata", "support" if hit else "contradiction",
                f".comment records {hit[0]!r}" if hit else f".comment records only {rows[:3]}",
                "COMMENT_NAMES_COMPILER" if hit else "COMMENT_OMITS_COMPILER", conditional=not hit,
                assumptions=["every object's compiler is recorded in .comment (strippable; crt objects add GCC)"],
                witness={"comment": f.comment[:6]}, provenance=prov, inputs={"value": want})))
    else:
        value, how, conditional, why = facts_value(f, prop)
        for hid, data in candidates:
            want = (data or {}).get("value")
            if why:
                out.append((hid, "ABSTAIN", abstain(check, VERSION, statement, why[0], why[1], provenance=prov,
                                                    method="metadata_exact")))
                continue
            if prop == "entry":
                try:
                    want = int(str(want), 16) if not isinstance(want, int) else want
                except ValueError:
                    want = None
            elif isinstance(value, bool):
                want = want if isinstance(want, bool) else str(want).lower() in ("true", "yes", "1")
            else:
                want = str(want).lower()
            ok = want == value
            cond = conditional and not ok          # an absent symbol or a descriptive note never refutes outright
            out.append((hid, "PASS" if ok else "FAIL", receipt(
                check, VERSION, statement, "metadata" if conditional else "metadata_exact",
                "support" if ok else "contradiction",
                f"{how}: {prop} is {hex(value) if prop == 'entry' else value}", "MATCHES" if ok else "DIFFERS",
                conditional=bool(cond),
                assumptions=(["hardening checks are reached through the dynamic symbol table"] if prop in
                             ("canary", "fortify") and value is False else
                             ["the ABI note names the target OS"] if prop == "os" else []),
                witness={"claimed": (data or {}).get("value"), "binary": hex(value) if prop == "entry" else value},
                provenance=prov, inputs={"property": prop, "value": (data or {}).get("value")})))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


@xbin.plugin(name="property_validator", category=CATEGORY, display_name="Property Validator",
             description="Checks proposed binary properties against the ELF headers, dynamic section and tables.",
             is_validator=True)
class PropertyValidator:
    def __init__(self):
        self.facts = {}

    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        img, _, _, problem = open_binary(task.binary_id, task.binary_path)
        if img is None or img.kind != "elf":
            r = abstain(f"properties.{task.item_key}", VERSION, "the property has the claimed value",
                        (problem or ("UNSUPPORTED_FORMAT",))[0], (problem or (0, "ELF only"))[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        if task.binary_id not in self.facts:
            self.facts = {task.binary_id: ElfFacts.open(task.binary_path)}
        for hid, verdict, r in check_property(self.facts[task.binary_id], task.item_key,
                                              [(h["id"], h.get("data")) for h in hyps]):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

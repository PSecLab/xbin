"""Imports verifier: the ELF dynamic linker's own records.

An ELF binary imports a symbol exactly when its dynamic symbol table holds it
undefined; the version-needed table names the library and version it binds
to; relocations name the GOT slots that refer to it, and a PLT stub jumps
through one. Those are the facts the loader reads, so these checks are exact.

``imports.present`` (claim: the binary imports the name)
    PASS when ``.dynsym`` holds the name undefined; FAIL when it does not (or
    the binary has no dynamic symbol table: nothing is imported).
``imports.version`` / ``imports.library`` / ``imports.address`` / ``imports.kind`` (fields)
    PASS/FAIL against the version-needed entry, the relocation slots and PLT
    stub, and the symbol type. ELF binds a library to a symbol only through
    symbol versioning: an unversioned import's library is ABSTAIN.

PE and Mach-O abstain (``UNSUPPORTED_FORMAT``); loader observation (which
library actually satisfies the import at run time) is not implemented.
"""
import xbin

from vcheck import open_binary
from velf import ElfFacts
from vreceipt import Clock, abstain, receipt

CATEGORY = "imports"
VERSION = "1"


def _name(key):
    return str(key).split("@")[0]


def check_import(facts, key, candidates):
    clock = Clock()
    name = _name(key)
    prov = {"format": "elf", "tables": [".dynsym", ".gnu.version_r", "relocations"]}
    imp = facts.imports.get(name)
    out = []
    claim = (receipt("imports.present", VERSION, "the binary imports this name", "metadata_exact", "support",
                     f"`.dynsym` holds `{name}` undefined" + (f", bound to {imp['library']} {imp['version']}"
                                                               if imp and imp["library"] else ""),
                     "UNDEFINED_DYNAMIC_SYMBOL", witness={"symbol": name, "slots": [hex(s) for s in imp["slots"]]},
                     provenance=prov, inputs={"name": name, "binary": facts.path})
             if imp else
             receipt("imports.present", VERSION, "the binary imports this name", "metadata_exact", "contradiction",
                     (f"`.dynsym` has no undefined `{name}`" + (" (it defines it)" if name in facts.exports else "")
                      if facts.has_dynsym else "the binary has no dynamic symbol table: it imports nothing"),
                     "NOT_IMPORTED", witness={"imports": len(facts.imports), "dynamic": facts.has_dynsym},
                     provenance=prov, inputs={"name": name, "binary": facts.path}))
    for hid, data in candidates:
        data = data or {}
        out.append((hid, "PASS" if imp else "FAIL", claim))
        if not imp:
            continue
        for field, actual, ok, why in _fields(data, imp):
            locator = {"field": field}
            if ok is None:
                out.append((hid, "ABSTAIN", abstain(f"imports.{field}", VERSION, f"{field} matches the binary",
                                                    "NOT_RECORDED", why, method="metadata_exact", scope="field",
                                                    locator=locator, provenance=prov)))
            else:
                out.append((hid, "PASS" if ok else "FAIL", receipt(
                    f"imports.{field}", VERSION, f"{field} matches the binary", "metadata_exact",
                    "support" if ok else "contradiction", why, "FIELD_MATCHES" if ok else "FIELD_DIFFERS",
                    scope="field", locator=locator, witness={"claimed": data.get(field), "binary": actual},
                    provenance=prov, inputs={"name": name, field: data.get(field)})))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


def _fields(data, imp):
    if data.get("version"):
        v = imp["version"]
        yield ("version", v, None if v is None else v == data["version"],
               f"the import is {'unversioned' if v is None else 'versioned ' + v}")
    if data.get("library"):
        lib = imp["library"]
        yield ("library", lib, None if lib is None else lib == data["library"],
               "an unversioned ELF import names no library; any DT_NEEDED library may satisfy it" if lib is None
               else f"its version-needed entry binds it to {lib}")
    if data.get("address"):
        try:
            a = int(str(data["address"]), 16)
        except ValueError:
            a = None
        places = set(imp["slots"]) | ({imp["plt"]} if imp["plt"] is not None else set())
        yield ("address", sorted(hex(p) for p in places), a in places,
               f"{data['address']} is {'one' if a in places else 'none'} of its GOT slots / PLT stub "
               f"({', '.join(hex(p) for p in sorted(places)) or 'none'})")
    if data.get("kind") and imp["type"] in ("STT_FUNC", "STT_OBJECT"):
        yield ("kind", imp["kind"], imp["kind"] == data["kind"], f"its symbol type is {imp['type']}")


@xbin.plugin(name="import_validator", category=CATEGORY, display_name="Import Validator",
             description="Checks proposed imports against the ELF dynamic symbol, version and relocation tables.",
             is_validator=True)
class ImportValidator:
    def __init__(self):
        self.facts = {}

    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        img, dec, _, problem = open_binary(task.binary_id, task.binary_path)
        if img is None or img.kind != "elf":
            r = abstain("imports.present", VERSION, "the binary imports this name",
                        (problem or ("UNSUPPORTED_FORMAT",))[0], (problem or (0, "ELF only"))[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        if task.binary_id not in self.facts:
            f = ElfFacts.open(task.binary_path)
            if dec is not None and img.arch in ("x86_64", "x86"):
                f.resolve_plt(dec)
            self.facts = {task.binary_id: f}
        for hid, verdict, r in check_import(self.facts[task.binary_id], task.item_key,
                                            [(h["id"], h.get("data")) for h in hyps]):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

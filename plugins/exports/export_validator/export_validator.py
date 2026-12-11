"""Exports verifier: the symbols the binary defines for others.

Per the standard, an ELF export is a GLOBAL or WEAK defined FUNC/OBJECT
symbol in ``.dynsym`` or ``.symtab``. These checks read exactly those tables.

``exports.address`` (claim: the symbol's address)
    PASS when the name is defined at that address; FAIL when it is defined
    only elsewhere, or not defined at all.
``exports.kind`` / ``exports.size`` (fields)
    PASS/FAIL against the symbol's type and size.

PE export directories and Mach-O export tries abstain (``UNSUPPORTED_FORMAT``).
"""
import xbin

from vcheck import open_binary
from velf import ElfFacts
from vreceipt import Clock, abstain, receipt

CATEGORY = "exports"
VERSION = "1"


def check_export(facts, key, candidates):
    clock = Clock()
    name = str(key).split("@")[0]
    rows = facts.exports.get(name) or facts.exports.get(str(key)) or []
    prov = {"format": "elf", "tables": sorted({r["table"] for r in rows}) or [".dynsym", ".symtab"]}
    at = {r["address"]: r for r in rows}
    out = []
    for hid, data in candidates:
        data = data or {}
        try:
            a = int(str(data.get("address")), 16)
        except (TypeError, ValueError):
            a = None
        common = dict(provenance=prov, inputs={"name": name, "address": a, "binary": facts.path})
        if a in at:
            out.append((hid, "PASS", receipt("exports.address", VERSION, "the name is defined at this address",
                                             "metadata_exact", "support",
                                             f"`{name}` is a {at[a]['bind'][4:].lower()} {at[a]['kind']} defined at "
                                             f"{a:#x} ({at[a]['table']})", "DEFINED_HERE", witness=at[a], **common)))
        else:
            where = ", ".join(f"{r['address']:#x} ({r['table']})" for r in rows)
            out.append((hid, "FAIL", receipt("exports.address", VERSION, "the name is defined at this address",
                                             "metadata_exact", "contradiction",
                                             f"`{name}` is defined at {where}, not {data.get('address')}" if rows else
                                             f"no GLOBAL/WEAK function or object named `{name}` is defined in "
                                             f"{'.dynsym or .symtab' if facts.has_symtab else '.dynsym (no .symtab)'}",
                                             "DEFINED_ELSEWHERE" if rows else "NOT_DEFINED",
                                             witness={"definitions": [dict(r, address=hex(r["address"])) for r in rows]},
                                             **common)))
            continue
        r = at[a]
        for field, actual in (("kind", r["kind"]), ("size", r["size"])):
            if data.get(field) is None:
                continue
            ok = data[field] == actual
            out.append((hid, "PASS" if ok else "FAIL", receipt(
                f"exports.{field}", VERSION, f"{field} matches the symbol", "metadata_exact",
                "support" if ok else "contradiction", f"the symbol's {field} is {actual}",
                "FIELD_MATCHES" if ok else "FIELD_DIFFERS", scope="field", locator={"field": field},
                witness={"claimed": data[field], "binary": actual}, **common)))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


@xbin.plugin(name="export_validator", category=CATEGORY, display_name="Export Validator",
             description="Checks proposed exports against the ELF dynamic and static symbol tables.",
             is_validator=True)
class ExportValidator:
    def __init__(self):
        self.facts = {}

    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        img, _, _, problem = open_binary(task.binary_id, task.binary_path)
        if img is None or img.kind != "elf":
            r = abstain("exports.address", VERSION, "the name is defined at this address",
                        (problem or ("UNSUPPORTED_FORMAT",))[0], (problem or (0, "ELF only"))[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        if task.binary_id not in self.facts:
            self.facts = {task.binary_id: ElfFacts.open(task.binary_path)}
        for hid, verdict, r in check_export(self.facts[task.binary_id], task.item_key,
                                            [(h["id"], h.get("data")) for h in hyps]):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

import os

import xbin

CATEGORY = "exports"
KINDS = {"FUNC": "function", "OBJ": "data", "OBJECT": "data"}


def exports(r2):
    """Defined functions and data objects; untyped symbols (section markers
    such as ``_edata``) are not exports in the standard's sense."""
    for sym in r2.cmdj("iEj") or []:
        kind = KINDS.get(sym.get("type"))
        name = sym.get("realname") or sym.get("name")
        if not kind or not name or sym.get("is_imported") or not sym.get("vaddr"):
            continue
        data = {"address": hex(sym["vaddr"]), "kind": kind}
        if sym.get("size"):
            data["size"] = sym["size"]
        yield name, data


@xbin.plugin(
    name="radare_exports",
    category=CATEGORY,
    display_name="radare2 Exports",
    description="Lists the functions and data objects the binary defines for others, as radare2 reports them (`iEj`)."
)
class RadareExportsWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path, analysis=None) as r2:
            posted = sum(xbin.post_result(item_key=name, data=data, confidence=0.9) for name, data in exports(r2))
        print(f"[SUCCESS] radare2 posted {posted} exports for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

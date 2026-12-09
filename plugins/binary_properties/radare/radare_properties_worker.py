import os

import xbin

CATEGORY = "binary_properties"


def properties(r2):
    """``{property: value}`` from ``iIj`` (and ``iej`` for the entry point)."""
    info = r2.cmdj("iIj") or {}
    out = {}
    for prop, key in (("nx", "nx"), ("pie", "pic"), ("canary", "canary"), ("stripped", "stripped"),
                      ("static", "static")):
        if isinstance(info.get(key), bool):
            out[prop] = info[key]
    relro = {"full": "full", "partial": "partial", "no": "none", "none": "none"}.get(str(info.get("relro", "")).lower())
    if relro and info.get("bintype") == "elf":
        out["relro"] = relro
    for prop, key in (("compiler", "compiler"), ("language", "lang"), ("os", "os")):
        if isinstance(info.get(key), str) and info[key].strip():
            out[prop] = info[key].strip()
    entries = [e for e in r2.cmdj("iej") or [] if e.get("type") == "program"]
    if entries:
        out["entry"] = hex(entries[0]["vaddr"])
    return out


@xbin.plugin(
    name="radare_properties",
    category=CATEGORY,
    display_name="radare2 Properties",
    description="Reports the binary's properties as radare2's `iIj` and `iej` give them."
)
class RadarePropertiesWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path, analysis=None) as r2:
            props = properties(r2)
        posted = sum(xbin.post_result(item_key=k, data={"value": v}, confidence=0.85) for k, v in props.items())
        print(f"[SUCCESS] radare2 posted {posted} properties for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

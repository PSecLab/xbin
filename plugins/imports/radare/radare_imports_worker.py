import os

import xbin

CATEGORY = "imports"
KINDS = {"FUNC": "function", "OBJ": "data", "OBJECT": "data"}


def imports(r2):
    for imp in r2.cmdj("iij") or []:
        name = imp.get("name")
        if not name:
            continue
        data = {}
        if imp.get("libname"):
            data["library"] = imp["libname"]
        if imp.get("type") in KINDS:
            data["kind"] = KINDS[imp["type"]]
        if imp.get("plt"):
            data["address"] = hex(imp["plt"])
        yield name, data


@xbin.plugin(
    name="radare_imports",
    category=CATEGORY,
    display_name="radare2 Imports",
    description="Lists the binary's imported symbols as radare2 reports them (`iij`)."
)
class RadareImportsWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path, analysis=None) as r2:
            posted = sum(xbin.post_result(item_key=name, data=data, confidence=0.9) for name, data in imports(r2))
        print(f"[SUCCESS] radare2 posted {posted} imports for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

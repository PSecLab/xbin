import os

import xbin

CATEGORY = "imports"


@xbin.plugin(
    name="lief_imports",
    category=CATEGORY,
    display_name="LIEF Imports",
    description="Lists the binary's imported symbols with their library, version and slot (ELF, PE, Mach-O)."
)
class LiefImportsWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import lief_helpers as L
        if requested_goals and CATEGORY not in requested_goals:
            return
        posted = 0
        for imp in L.Parsed(binary_path).imports():
            name = imp.pop("name")
            posted += xbin.post_result(item_key=name, data=imp, confidence=0.95)
        print(f"[SUCCESS] LIEF posted {posted} imports for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

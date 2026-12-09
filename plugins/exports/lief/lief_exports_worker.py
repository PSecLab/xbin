import os

import xbin

CATEGORY = "exports"


@xbin.plugin(
    name="lief_exports",
    category=CATEGORY,
    display_name="LIEF Exports",
    description="Lists the functions and data objects the binary defines for others, with their addresses."
)
class LiefExportsWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import lief_helpers as L
        if requested_goals and CATEGORY not in requested_goals:
            return
        posted = 0
        for name, address, kind, size in L.Parsed(binary_path).defined_globals():
            data = {"address": hex(address), "kind": kind}
            if size:
                data["size"] = size
            posted += xbin.post_result(item_key=name, data=data, confidence=0.95)
        print(f"[SUCCESS] LIEF posted {posted} exports for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

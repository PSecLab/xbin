import os

import xbin

CATEGORY = "function_boundary"


def _boundary(func):
    addr, size = func["offset"], func.get("size", 0)
    return {"end": hex(addr + size), "size": size, "name_hint": func.get("name", f"fcn.{hex(addr)}")}


@xbin.plugin(
    name="radare_boundaries",
    category=CATEGORY,
    display_name="radare2 Boundaries",
    description="Uses radare2 (r2pipe) to extract function boundary offsets and sizes."
)
class RadareBoundaryWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if CATEGORY not in (requested_goals or []):
            return
        import r2pipe
        filename = os.path.basename(binary_path)
        print(f"[*] Radare2 searching for boundaries in: {filename}")
        r2 = r2pipe.open(binary_path)  # load headers: link-time addresses, not file offsets
        try:
            print("[*] Running standard analysis (aa)...")
            r2.cmd("aa")
            functions = r2.cmdj("afllj") or []
            for func in functions:
                xbin.post_result(item_key=hex(func["offset"]), data=_boundary(func), confidence=0.85)
            print(f"[SUCCESS] Radare2 recovered {len(functions)} boundaries for {filename}")
        finally:
            r2.quit()

    def on_refine(self, binary_path: str, items: list):
        """Re-examine starts the orchestrator asks about -- typically ones
        only another tool found: analyse a function at exactly that address,
        and post what radare2 finds there (agreement corroborates the claim;
        a different end is a real dispute)."""
        import r2pipe
        r2 = r2pipe.open(binary_path)
        try:
            r2.cmd("aa")
            answered = 0
            for item in items:
                addr = int(item["item_key"], 16)
                found = [f for f in (r2.cmdj(f"afij @ {addr}") or []) if f.get("offset") == addr]
                if not found:                       # not a start in radare2's own analysis: try one there
                    r2.cmd(f"af @ {addr}")
                    found = [f for f in (r2.cmdj(f"afij @ {addr}") or []) if f.get("offset") == addr]
                if found and found[0].get("size"):
                    xbin.post_result(item_key=item["item_key"], data=_boundary(found[0]), confidence=0.85)
                    answered += 1
            print(f"[refine] radare2 answered {answered}/{len(items)} starts")
        finally:
            r2.quit()


if __name__ == "__main__":
    xbin.start_worker()

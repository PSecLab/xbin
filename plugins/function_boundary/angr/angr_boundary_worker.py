import os

import xbin

CATEGORY = "function_boundary"


def _boundary(addr, func):
    return {"end": hex(addr + func.size), "size": func.size, "name_hint": func.name}


def _project(binary_path):
    import angr
    proj = angr.Project(binary_path, auto_load_libs=False)
    # xbin keys results by link-time address (the binary's own header
    # addresses; 0-based for position-independent code). angr maps such
    # binaries elsewhere, so undo its move.
    main = proj.loader.main_object
    return proj, main, main.mapped_base - main.linked_base


@xbin.plugin(
    name="angr_boundaries",
    category=CATEGORY,
    display_name="angr Boundaries",
    description="Uses angr to recover function boundary start addresses and sizes."
)
class AngrBoundaryWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if CATEGORY not in (requested_goals or []):
            return
        print(f"[*] Angr searching for boundaries in: {binary_path}")
        proj, main, delta = _project(binary_path)
        cfg = proj.analyses.CFGFast()
        count = 0
        for addr, func in cfg.kb.functions.items():
            if func.is_simprocedure or func.is_syscall or not main.contains_addr(addr):
                continue  # stubs for imports, not code in this binary
            xbin.post_result(item_key=addr - delta, data=_boundary(addr - delta, func), confidence=1.0)
            count += 1
        print(f"[SUCCESS] Recovered {count} function boundaries for {os.path.basename(binary_path)}")

    def on_refine(self, binary_path: str, items: list):
        """Re-examine starts the orchestrator asks about -- typically ones
        only another tool found: recover the CFG from exactly those starts
        (no scanning, no prologue guessing) and post the function angr finds
        at each. Agreement corroborates the claim; a different end is a real
        dispute."""
        proj, main, delta = _project(binary_path)
        thumb = proj.arch.name.startswith("ARM")
        wanted = {}
        for item in items:
            addr = int(item["item_key"], 16) + delta
            # On ARM a Thumb function's start is odd in angr; ask about both.
            for start in ({addr, addr | 1} if thumb else {addr}):
                wanted[start] = item["item_key"]
        cfg = proj.analyses.CFGFast(function_starts=sorted(wanted), start_at_entry=False, symbols=False,
                                    function_prologues=False, force_complete_scan=False)
        answered = set()
        for start, key in wanted.items():
            func = cfg.kb.functions.function(addr=start)
            if func is None or not func.size or key in answered or not main.contains_addr(start):
                continue
            addr = int(key, 16)
            xbin.post_result(item_key=key, data=_boundary(addr, func), confidence=1.0)
            answered.add(key)
        print(f"[refine] angr answered {len(answered)}/{len(items)} starts")


if __name__ == "__main__":
    xbin.start_worker()

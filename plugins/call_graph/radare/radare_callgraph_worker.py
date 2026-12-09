import os

import xbin

CATEGORY = "call_graph"
INDIRECT_OPS = ("ucall", "ircall", "rcall", "icall")


def code_ranges(r2):
    """``[(start, end)]`` of the executable sections."""
    return [(s["vaddr"], s["vaddr"] + s["vsize"]) for s in r2.cmdj("iSj") or []
            if "x" in (s.get("perm") or "") and s.get("vsize")]


def calls(r2, addr, code, names):
    """``{callees, indirect_calls, names}`` of the function at ``addr``. Only a
    call into code is a callee: ``call [got]`` references the slot, which is
    data, and is counted as indirect (its instruction is)."""
    callees = {x["ref"] for x in r2.cmdj(f"axffj @ {addr}") or []
               if x.get("type") == "CALL" and any(lo <= x["ref"] < hi for lo, hi in code)}
    ops = (r2.cmdj(f"pdfj @ {addr}") or {}).get("ops") or []
    indirect = sum(1 for op in ops if op.get("type") in INDIRECT_OPS)
    ordered = sorted(callees)
    return {"callees": [hex(a) for a in ordered], "indirect_calls": indirect,
            "names": {hex(a): names[a] for a in ordered if a in names}}


@xbin.plugin(
    name="radare_callgraph",
    category=CATEGORY,
    display_name="radare2 Call Graph",
    description="Lists each function's direct callees from radare2's cross-references (`axffj`)."
)
class RadareCallGraphWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path) as r2:
            code = code_ranges(r2)
            names = {f["offset"]: f["name"] for f in r2.cmdj("aflj") or []}
            posted = sum(xbin.post_result(item_key=hex(f["offset"]), data=calls(r2, f["offset"], code, names),
                                          confidence=0.8)
                         for f in R.functions(r2))
        print(f"[SUCCESS] radare2 posted the calls of {posted} functions for {os.path.basename(binary_path)}")

    def on_refine(self, binary_path: str, items: list):
        import radare_helpers as R
        with R.session(binary_path) as r2:
            code = code_ranges(r2)
            names = {f["offset"]: f["name"] for f in r2.cmdj("aflj") or []}
            answered = 0
            for item in items:
                addr = int(item["item_key"], 16)
                func = R.function_at(r2, addr)
                if func is not None and not R.is_import_stub(func):
                    answered += xbin.post_result(item_key=item["item_key"], data=calls(r2, addr, code, names),
                                                 confidence=0.8)
        print(f"[refine] radare2 answered {answered}/{len(items)} call sets")


if __name__ == "__main__":
    xbin.start_worker()

import os

import xbin

CATEGORY = "call_graph"


def calls(L, func):
    """``{callees, indirect_calls, names}``: the call sites' targets that are
    code of this binary (an import's PLT stub included); a target angr could
    not resolve, or one outside the binary, is an indirect call."""
    callees, names, indirect = set(), {}, 0
    for site in func.get_call_sites():
        target = func.get_call_target(site)
        if target is None or not L.own(target):
            indirect += 1
            continue
        address = L.addr(target)
        callees.add(address)
        callee = L.kb.functions.function(addr=target)
        if callee is not None:
            names[address] = callee.name
    return {"callees": sorted(callees, key=lambda a: int(a, 16)), "indirect_calls": indirect, "names": names}


@xbin.plugin(
    name="angr_callgraph",
    category=CATEGORY,
    display_name="angr Call Graph",
    description="Lists each function's direct callees from angr's fast CFG call sites."
)
class AngrCallGraphWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import angr_helpers as H
        if requested_goals and CATEGORY not in requested_goals:
            return
        L = H.Loaded(binary_path)
        posted = sum(xbin.post_result(item_key=L.addr(func.addr), data=calls(L, func), confidence=0.85)
                     for func in L.functions())
        print(f"[SUCCESS] angr posted the calls of {posted} functions for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

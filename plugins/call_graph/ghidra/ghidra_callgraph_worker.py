import os

import xbin

CATEGORY = "call_graph"


def calls(prog, func):
    """``{callees, indirect_calls, names}`` of ``func``: the fixed targets of
    its call instructions, and how many calls go through a register or memory."""
    callees, names, indirect = set(), {}, 0
    for ins in prog.listing.getInstructions(func.getBody(), True):
        flow = ins.getFlowType()
        if not flow.isCall():
            continue
        if flow.isComputed():
            indirect += 1
            continue
        for target in ins.getFlows():
            address = prog.addr(target)
            callees.add(address)
            callee = prog.fm.getFunctionAt(target)
            if callee is not None:
                names[address] = str(callee.getName())
    return {"callees": sorted(callees, key=lambda a: int(a, 16)), "indirect_calls": indirect, "names": names}


def post(prog, func):
    return xbin.post_result(item_key=prog.addr(func.getEntryPoint()), data=calls(prog, func), confidence=0.9)


@xbin.plugin(
    name="ghidra_callgraph",
    category=CATEGORY,
    display_name="Ghidra Call Graph",
    description="Lists each function's direct callees from Ghidra's analysed instruction flows."
)
class GhidraCallGraphWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import ghidra_helpers as G
        if requested_goals and CATEGORY not in requested_goals:
            return
        with G.program(binary_path) as prog:
            posted = sum(post(prog, func) for func in prog.functions())
        print(f"[SUCCESS] Ghidra posted the calls of {posted} functions for {os.path.basename(binary_path)}")

    def on_refine(self, binary_path: str, items: list):
        import ghidra_helpers as G
        with G.program(binary_path) as prog:
            answered = 0
            for item in items:
                func = prog.function_at(item["item_key"])
                if func is not None and not func.isThunk() and not func.isExternal():
                    answered += post(prog, func)
        print(f"[refine] Ghidra answered {answered}/{len(items)} call sets")


if __name__ == "__main__":
    xbin.start_worker()

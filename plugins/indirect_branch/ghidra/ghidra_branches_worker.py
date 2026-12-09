import os

import xbin

CATEGORY = "indirect_branch"


def branches(prog, func):
    """``(instruction address, data)`` for each computed jump or call in
    ``func`` whose targets Ghidra resolved (switch analysis attaches them as
    flow references)."""
    entry = prog.addr(func.getEntryPoint())
    for ins in prog.listing.getInstructions(func.getBody(), True):
        flow = ins.getFlowType()
        if not flow.isComputed() or not (flow.isJump() or flow.isCall()):
            continue
        # Code of this binary only: a call through the GOT "resolves" to Ghidra's
        # placeholder for the import, which is not a target in the binary.
        targets = {prog.addr(ref.getToAddress()) for ref in ins.getReferencesFrom()
                   if ref.getReferenceType().isFlow() and prog.is_code(ref.getToAddress())}
        if not targets:
            continue
        kind = "indirect_call" if flow.isCall() else ("jump_table" if len(targets) > 1 else "indirect_jump")
        yield prog.addr(ins.getAddress()), {"targets": sorted(targets, key=lambda a: int(a, 16)),
                                            "kind": kind, "function": entry}


@xbin.plugin(
    name="ghidra_branches",
    category=CATEGORY,
    display_name="Ghidra Indirect Branches",
    description="Reports the targets Ghidra resolved for indirect jumps and calls (switch tables included)."
)
class GhidraBranchesWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import ghidra_helpers as G
        if requested_goals and CATEGORY not in requested_goals:
            return
        posted = 0
        with G.program(binary_path) as prog:
            for func in prog.functions():
                for key, data in branches(prog, func):
                    posted += xbin.post_result(item_key=key, data=data, confidence=0.9)
        print(f"[SUCCESS] Ghidra posted {posted} resolved indirect branches for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

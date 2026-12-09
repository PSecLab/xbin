import os

import xbin

CATEGORY = "indirect_branch"


def branches(L):
    """``(instruction address, data)`` for each indirect jump or call angr
    resolved to code in this binary."""
    for ij in L.cfg.indirect_jumps.values():
        if ij.ins_addr is None or not L.own(ij.ins_addr):
            continue
        targets = {L.addr(t) for t in ij.resolved_targets if L.own(t)}
        if not targets:
            continue
        if ij.jumpkind == "Ijk_Call":
            kind = "indirect_call"
        else:
            kind = "jump_table" if ij.jumptable else "indirect_jump"
        data = {"targets": sorted(targets, key=lambda a: int(a, 16)), "kind": kind}
        if ij.func_addr is not None:
            data["function"] = L.addr(ij.func_addr)
        if ij.jumptable_addr is not None:
            data["table"] = L.addr(ij.jumptable_addr)
        yield L.addr(ij.ins_addr), data


@xbin.plugin(
    name="angr_branches",
    category=CATEGORY,
    display_name="angr Indirect Branches",
    description="Reports the targets angr's indirect-jump resolvers (jump tables and others) found."
)
class AngrBranchesWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import angr_helpers as H
        if requested_goals and CATEGORY not in requested_goals:
            return
        L = H.Loaded(binary_path)
        posted = sum(xbin.post_result(item_key=key, data=data, confidence=0.85) for key, data in branches(L))
        print(f"[SUCCESS] angr posted {posted} resolved indirect branches for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

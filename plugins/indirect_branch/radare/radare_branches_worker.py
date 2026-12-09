import os

import xbin

CATEGORY = "indirect_branch"


def switches(r2):
    """``(jump instruction address, data)`` for each switch table radare2
    recovered. ``switch_op`` sits on a block of the switch; its ``addr`` is
    the table's indirect jump, which the standard keys (not the block, whose
    last instruction is a different one on ARM)."""
    import radare_helpers as R
    found = {}                                   # jump -> (function, targets)
    for func in R.functions(r2):
        for block in r2.cmdj(f"afbj @ {func['offset']}") or []:
            op = block.get("switch_op")
            if not op or op.get("addr") is None:
                continue
            # One switch can be described on several blocks (the cases on one,
            # the default on another): one jump, the union of their targets.
            entry = found.setdefault(op["addr"], (func["offset"], set()))
            entry[1].update(c["jump"] for c in op.get("cases") or [] if c.get("jump") is not None)
    for jump, (func, targets) in sorted(found.items()):
        if targets:
            yield hex(jump), {"targets": [hex(t) for t in sorted(targets)], "kind": "jump_table", "function": hex(func)}


@xbin.plugin(
    name="radare_branches",
    category=CATEGORY,
    display_name="radare2 Switch Tables",
    description="Reports the switch tables radare2's analysis recovered."
)
class RadareBranchesWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path) as r2:
            posted = sum(xbin.post_result(item_key=key, data=data, confidence=0.8) for key, data in switches(r2))
        print(f"[SUCCESS] radare2 posted {posted} switch tables for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

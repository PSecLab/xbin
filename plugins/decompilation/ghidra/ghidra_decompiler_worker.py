import os

import xbin

CATEGORY = "decompilation"


@xbin.plugin(
    name="ghidra_decompiler",
    category=CATEGORY,
    display_name="Ghidra Decompiler",
    description="Decompiles every function to C with Ghidra's decompiler."
)
class GhidraDecompilerWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import ghidra_helpers as G
        if requested_goals and CATEGORY not in requested_goals:
            return
        posted = failed = 0
        with G.program(binary_path) as prog:
            for func in prog.functions():
                res = prog.decompile(func)
                if res is None:
                    failed += 1
                    continue
                data = {"source": str(res.getDecompiledFunction().getC()).strip(), "language": "c",
                        "name_hint": str(func.getName())}
                posted += xbin.post_result(item_key=prog.addr(func.getEntryPoint()), data=data, confidence=0.9)
        print(f"[SUCCESS] Ghidra decompiled {posted} functions ({failed} failed) in {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

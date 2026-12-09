import os

import xbin

CATEGORY = "decompilation"
MAX_BLOCKS = int(os.getenv("XBIN_ANGR_DECOMPILE_MAX_BLOCKS", "400"))


@xbin.plugin(
    name="angr_decompiler",
    category=CATEGORY,
    display_name="angr Decompiler",
    description="Decompiles every function to C with angr's decompiler."
)
class AngrDecompilerWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import angr_helpers as H
        if requested_goals and CATEGORY not in requested_goals:
            return
        L = H.Loaded(binary_path)
        L.proj.analyses.CompleteCallingConventions(recover_variables=True, cfg=L.cfg.model)
        posted = failed = skipped = 0
        for func in L.functions():
            if len(func.block_addrs_set) > MAX_BLOCKS:
                skipped += 1
                continue
            try:
                dec = L.proj.analyses.Decompiler(func, cfg=L.cfg.model)
                text = dec.codegen.text if dec.codegen else None
            except Exception as e:                  # one function's failure is not the run's
                print(f"[!] {func.name}: {type(e).__name__}: {e}")
                text = None
            if not text:
                failed += 1
                continue
            posted += xbin.post_result(item_key=L.addr(func.addr),
                                       data={"source": text.strip(), "language": "c", "name_hint": func.name},
                                       confidence=0.75)
        print(f"[SUCCESS] angr decompiled {posted} functions ({failed} failed, {skipped} over "
              f"{MAX_BLOCKS} blocks) in {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

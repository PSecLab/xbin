import os
import time
import traceback
import xbin

def _function_graph(agfj, entry):
    """``{nodes, edges}`` from radare2's ``agfj`` output for one function, or None."""
    graph = (agfj or [None])[0] if isinstance(agfj, list) else agfj
    blocks = (graph or {}).get("blocks") or []
    if not any(b.get("offset") == entry for b in blocks):
        return None
    nodes, edges = [], []
    for b in blocks:
        nodes.append({"id": hex(b["offset"]), "size": b.get("size", 0)})
        if "jump" in b:   # taken branch, or the only successor
            nxt = b["offset"] + b.get("size", 0)
            edges.append({"source": hex(b["offset"]), "target": hex(b["jump"]),
                          "type": "fallthrough" if "fail" not in b and b["jump"] == nxt else "jump"})
        if "fail" in b:   # the not-taken side of a conditional branch
            edges.append({"source": hex(b["offset"]), "target": hex(b["fail"]), "type": "fallthrough"})
    return {"nodes": nodes, "edges": edges}


@xbin.plugin(
    name="radare_cfg",
    category="cfg_generation",
    display_name="radare2 CFG",
    description="Generates Control Flow Graph using radare2."
)
class RadareWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if "cfg_generation" not in requested_goals:
            print(f"[*] CFG generation not requested for {os.path.basename(binary_path)}. Skipping.")
            return

        import r2pipe

        filename = os.path.basename(binary_path)
        print(f"[*] Radare2 initiating session for {filename}")
        start_time = time.time()
        
        try:
            r2 = r2pipe.open(binary_path)  # load headers: link-time addresses, not file offsets
            
            print("[*] Running standard analysis (aa)...")
            r2.cmd("aa")
            
            # One graph per function, keyed by its entry address (the standard
            # cfg_generation format), so tools' graphs of a function compete.
            functions = r2.cmdj("aflj") or []
            posted = 0
            for func in functions:
                graph = _function_graph(r2.cmdj(f"agfj @ {func['offset']}"), func["offset"])
                if graph and xbin.post_result(item_key=func["offset"], data=graph, confidence=0.85):
                    posted += 1
            print(f"[+] Posted the CFGs of {posted}/{len(functions)} functions for '{filename}' "
                  f"in {time.time() - start_time:.2f}s")
            r2.quit()
            
        except Exception as e:
            print(f"[ERROR] Radare2 analysis failed: {e}")
            traceback.print_exc()

    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        if category == "cfg_generation" and new_hypothesis:   # None for stamp events
            print(f"[*] Observed CFG update for {item_key} from {new_hypothesis.get('backend')} (Score: {new_hypothesis.get('score')})")

if __name__ == "__main__":
    xbin.start_worker()

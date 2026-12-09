import os
import time
import traceback
import xbin

def _edge_type(src, dst, kind):
    """angr's transition kinds, in the standard's edge vocabulary."""
    if kind == "transition":
        return "fallthrough" if dst.addr == src.addr + src.size else "jump"
    if kind == "fake_return":            # the return site after a call
        return "fallthrough"
    return {"call": "call", "return": "return"}.get(kind, "other")


def _function_graph(func, delta=0):
    """``{nodes, edges}`` of one angr Function's intra-procedural CFG, or None.
    ``delta`` is subtracted from every address (see ``_link_delta``)."""
    if func.is_simprocedure or func.is_syscall:
        return None
    blocks = {b.addr: b for b in func.graph.nodes()}
    if func.addr not in blocks:
        return None
    nodes = [{"id": hex(a - delta), "size": b.size} for a, b in sorted(blocks.items())]
    edges = []
    for src, dst, attrs in func.transition_graph.edges(data=True):
        if src.addr in blocks and dst.addr in blocks:
            edges.append({"source": hex(src.addr - delta), "target": hex(dst.addr - delta),
                          "type": _edge_type(src, dst, attrs.get("type"))})
    return {"nodes": nodes, "edges": edges}


def _link_delta(proj):
    """How far angr moved the binary from its link-time base. xbin keys results
    by link-time addresses (the binary's own header addresses; 0-based for
    position-independent code), which angr remaps -- subtract this to undo it."""
    main = proj.loader.main_object
    return main.mapped_base - main.linked_base


@xbin.plugin(
    name="angr_cfg",
    category="cfg_generation",
    display_name="angr CFG",
    description="Generates Fast Control Flow Graph using angr."
)
class AngrWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if "cfg_generation" not in requested_goals:
            print(f"[*] CFG generation not requested for {os.path.basename(binary_path)}. Skipping.")
            return

        import angr

        print(f"[*] Angr starting intensive analysis of {binary_path}")
        start_time = time.time()
        
        try:
            print(f"[*] Loading binary into angr project...")
            proj = angr.Project(binary_path, auto_load_libs=False)
            print(f"[+] Project loaded. Architecture: {proj.arch}")
            
            print("[*] Generating Fast Control Flow Graph (CFGFast)...")
            cfg = proj.analyses.CFGFast()
            print(f"[+] CFG generation complete in {time.time() - start_time:.2f}s")
            
            # One graph per function, keyed by its entry address (the standard
            # cfg_generation format), so tools' graphs of a function compete.
            delta = _link_delta(proj)
            posted = 0
            main = proj.loader.main_object
            for func in cfg.kb.functions.values():
                if not main.contains_addr(func.addr):
                    continue  # stubs for imports, not code in this binary
                graph = _function_graph(func, delta)
                if graph and xbin.post_result(item_key=func.addr - delta, data=graph, confidence=0.9):
                    posted += 1
            filename = os.path.basename(binary_path)
            print(f"[+] Posted the CFGs of {posted} functions for '{filename}'")
            print(f"[SUCCESS] Angr analysis finalized for {filename}")
            
        except Exception as e:
            print(f"[ERROR] Angr analysis failed: {e}")
            traceback.print_exc()

    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        if category == "cfg_generation" and new_hypothesis:   # None for stamp events
            print(f"[*] Observed CFG update for {item_key} from {new_hypothesis.get('backend')} (Score: {new_hypothesis.get('score')})")

if __name__ == "__main__":
    xbin.start_worker()

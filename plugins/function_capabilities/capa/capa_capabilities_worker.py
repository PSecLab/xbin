import bisect
import json
import os
import subprocess

import xbin

CATEGORY = "function_capabilities"
TIMEOUT = int(os.getenv("XBIN_CAPA_TIMEOUT", "1800"))


def _linked_base(path):
    """Where the binary's own headers place it: the lowest PT_LOAD address of
    an ELF (0 for position-independent code). capa loads a PIE elsewhere, so
    its addresses are translated by the difference. PE and others: capa uses
    the image base the headers give, so ``None`` (no translation)."""
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        if f.read(4) != b"\x7fELF":
            return None
        f.seek(0)
        loads = [s["p_vaddr"] for s in ELFFile(f).iter_segments() if s["p_type"] == "PT_LOAD"]
        return min(loads) if loads else 0


def _addr(a):
    return a.get("value") if isinstance(a, dict) and a.get("type") == "absolute" else None


def by_function(doc, delta):
    """``{function address: [capability]}`` from capa's JSON result document:
    function-scope matches at the function, basic-block matches at the block's
    function (from capa's layout), instruction matches at the function that
    starts last before them. File-scope rules and library (building-block)
    rules are left out."""
    layout = doc["meta"]["analysis"].get("layout", {}).get("functions", [])
    starts = sorted(_addr(f["address"]) for f in layout if _addr(f["address"]) is not None)
    block_owner = {}
    for f in layout:
        for bb in f.get("matched_basic_blocks", []):
            block_owner[_addr(bb["address"])] = _addr(f["address"])

    def owner(addr, scope):
        if scope == "function":
            return addr
        if scope == "basic block" and addr in block_owner:
            return block_owner[addr]
        i = bisect.bisect_right(starts, addr) - 1
        return starts[i] if i >= 0 else None

    out = {}
    for name, rule in doc["rules"].items():
        meta = rule["meta"]
        scope = (meta.get("scopes") or {}).get("static")
        if meta.get("lib") or scope not in ("function", "basic block", "instruction"):
            continue
        cap = {"name": name}
        if meta.get("namespace"):
            cap["namespace"] = meta["namespace"]
        attack = [a.get("id") for a in meta.get("attack") or [] if a.get("id")]
        mbc = [m.get("id") for m in meta.get("mbc") or [] if m.get("id")]
        if attack:
            cap["attack"] = attack
        if mbc:
            cap["mbc"] = mbc
        for match in rule.get("matches") or []:
            addr = _addr(match[0])
            func = owner(addr, scope) if addr is not None else None
            if func is not None:
                caps = out.setdefault(hex(func - delta), {})
                caps.setdefault(name, cap)
    return {f: sorted(c.values(), key=lambda c: c["name"]) for f, c in out.items()}


@xbin.plugin(
    name="capa_capabilities",
    category=CATEGORY,
    display_name="capa Capabilities",
    description="Identifies what each function does (e.g. `encrypt data using RC4`, `create process`) with Mandiant capa's rules."
)
class CapaWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if requested_goals and CATEGORY not in requested_goals:
            return
        run = subprocess.run(["capa", "-j", binary_path], capture_output=True, text=True, timeout=TIMEOUT)
        if run.returncode != 0:
            raise RuntimeError(f"capa exited {run.returncode}: {run.stderr.strip()[-400:]}")
        doc = json.loads(run.stdout)
        linked = _linked_base(binary_path)
        base = _addr(doc["meta"]["analysis"].get("base_address")) or 0
        delta = 0 if linked is None else base - linked
        posted = 0
        for func, caps in by_function(doc, delta).items():
            posted += xbin.post_result(item_key=func, data={"capabilities": caps}, confidence=0.9)
        print(f"[SUCCESS] capa posted the capabilities of {posted} functions for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

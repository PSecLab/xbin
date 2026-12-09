import os

import xbin

CATEGORY = "function_prototype"
CONFIDENCE = {"library": 0.8, "decompiler": 0.8}


def prototype(prog, func):
    """The standard prototype of ``func`` from the decompiler's view of it,
    or ``None`` if it does not decompile."""
    import ghidra_helpers as G
    res = prog.decompile(func)
    proto = res.getHighFunction().getFunctionPrototype() if res and res.getHighFunction() else None
    if proto is None:
        return None
    params = []
    for i in range(proto.getNumParams()):
        p = proto.getParam(i)
        entry = {"name": str(p.getName()), "type": str(p.getDataType().getDisplayName())}
        location = G.storage_location(p.getStorage())
        if location:
            entry["location"] = location
        params.append(entry)
    return {"return_type": str(proto.getReturnType().getDisplayName()),
            "parameters": params,
            "variadic": bool(proto.isVarArg()),
            "calling_convention": str(proto.getModelName()),
            "noreturn": bool(func.hasNoReturn()),
            "declaration": str(res.getDecompiledFunction().getSignature()),
            "source": prog.signature_source(func),
            "name_hint": str(func.getName())}


def post(prog, func):
    data = prototype(prog, func)
    return bool(data) and xbin.post_result(item_key=prog.addr(func.getEntryPoint()), data=data,
                                           confidence=CONFIDENCE[data["source"]])


@xbin.plugin(
    name="ghidra_prototype",
    category=CATEGORY,
    display_name="Ghidra Prototypes",
    description="Recovers each function's prototype with Ghidra's decompiler (parameter IDs, storage, return type)."
)
class GhidraPrototypeWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import ghidra_helpers as G
        if requested_goals and CATEGORY not in requested_goals:
            return
        with G.program(binary_path) as prog:
            posted = sum(post(prog, func) for func in prog.functions())
        print(f"[SUCCESS] Ghidra posted {posted} prototypes for {os.path.basename(binary_path)}")

    def on_refine(self, binary_path: str, items: list):
        """Recover the prototype of each function asked about, defining the
        function first if Ghidra's own analysis did not find it."""
        import ghidra_helpers as G
        with G.program(binary_path) as prog:
            answered = 0
            for item in items:
                func = prog.function_at(item["item_key"])
                if func is not None and not func.isThunk() and not func.isExternal():
                    answered += post(prog, func)
        print(f"[refine] Ghidra answered {answered}/{len(items)} prototypes")


if __name__ == "__main__":
    xbin.start_worker()

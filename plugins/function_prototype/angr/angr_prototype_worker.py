import os

import xbin

CATEGORY = "function_prototype"


def _ctype(t):
    """An angr SimType as C text (``long long``, ``char*``); ``void`` for none."""
    if t is None:
        return "void"
    try:
        text = t.c_repr()
    except Exception:
        text = str(t)
    return "unknown" if text in ("BOT", "") else text


def _location(loc):
    reg = getattr(loc, "reg_name", None)
    if reg:
        return f"register:{reg}"
    off = getattr(loc, "stack_offset", None)
    return None if off is None else f"stack:{'+' if off >= 0 else '-'}{abs(off):#x}"


def prototype(L, func):
    proto = func.prototype
    if proto is None:
        return None
    params = [{"type": _ctype(t)} for t in proto.args]
    names = getattr(proto, "arg_names", None) or []
    for p, n in zip(params, names):
        if n:
            p["name"] = n
    if func.calling_convention is not None:
        try:
            for p, loc in zip(params, func.calling_convention.arg_locs(proto)):
                where = _location(loc)
                if where:
                    p["location"] = where
        except Exception:
            pass
    data = {"return_type": _ctype(proto.returnty), "parameters": params, "variadic": bool(proto.variadic),
            "noreturn": func.returning is False, "source": "inferred", "name_hint": func.name}
    if func.calling_convention is not None:
        data["calling_convention"] = type(func.calling_convention).__name__.replace("SimCC", "")
    return data


@xbin.plugin(
    name="angr_prototype",
    category=CATEGORY,
    display_name="angr Prototypes",
    description="Recovers each function's prototype with angr's calling-convention analysis."
)
class AngrPrototypeWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import angr_helpers as H
        if requested_goals and CATEGORY not in requested_goals:
            return
        L = H.Loaded(binary_path)
        L.proj.analyses.CompleteCallingConventions(recover_variables=True, cfg=L.cfg.model, analyze_callsites=True)
        posted = 0
        for func in L.functions():
            data = prototype(L, func)
            if data:
                posted += xbin.post_result(item_key=L.addr(func.addr), data=data, confidence=0.75)
        print(f"[SUCCESS] angr posted {posted} prototypes for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

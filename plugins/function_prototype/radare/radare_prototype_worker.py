import os

import xbin

CATEGORY = "function_prototype"


def prototype(r2, func):
    """The prototype radare2 settled on for ``func`` (``afcfj``: its type
    library for known names, else argument analysis)."""
    addr = func["offset"]
    cf = (r2.cmdj(f"afcfj @ {addr}") or [{}])[0]
    info = (r2.cmdj(f"afij @ {addr}") or [{}])[0]
    params = [{"name": a.get("name"), "type": a.get("type") or "unknown"} for a in cf.get("args") or []]
    data = {"return_type": cf.get("return") or "unknown", "parameters": params, "variadic": False,
            "noreturn": bool(info.get("noreturn")), "source": "inferred", "name_hint": func.get("name")}
    if info.get("calltype"):
        data["calling_convention"] = info["calltype"]
    if info.get("signature"):
        data["declaration"] = info["signature"].rstrip(";").strip()
    return data


@xbin.plugin(
    name="radare_prototype",
    category=CATEGORY,
    display_name="radare2 Prototypes",
    description="Recovers each function's prototype from radare2's `aaa` analysis (argument and type analysis)."
)
class RadarePrototypeWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path) as r2:
            posted = sum(xbin.post_result(item_key=hex(f["offset"]), data=prototype(r2, f), confidence=0.65)
                         for f in R.functions(r2))
        print(f"[SUCCESS] radare2 posted {posted} prototypes for {os.path.basename(binary_path)}")

    def on_refine(self, binary_path: str, items: list):
        import radare_helpers as R
        with R.session(binary_path) as r2:
            answered = 0
            for item in items:
                func = R.function_at(r2, int(item["item_key"], 16))
                if func is not None and not R.is_import_stub(func):
                    answered += xbin.post_result(item_key=item["item_key"], data=prototype(r2, func), confidence=0.65)
        print(f"[refine] radare2 answered {answered}/{len(items)} prototypes")


if __name__ == "__main__":
    xbin.start_worker()

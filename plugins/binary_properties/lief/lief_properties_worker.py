import os

import xbin

CATEGORY = "binary_properties"


def _elf(p, b):
    import lief
    imports = {i["name"] for i in p.imports()}
    out = {"canary": bool(imports & {"__stack_chk_fail", "__stack_chk_guard"}),
           "fortify": any(n.startswith("__") and n.endswith("_chk") and n != "__stack_chk_fail" for n in imports)}
    tags = lief.ELF.DynamicEntry.TAG
    has_relro = any(s.type == lief.ELF.Segment.TYPE.GNU_RELRO for s in b.segments)
    now = False
    for e in b.dynamic_entries:
        if e.tag == tags.BIND_NOW:
            now = True
        elif e.tag == tags.FLAGS and e.value & 0x8:            # DF_BIND_NOW
            now = True
        elif e.tag == tags.FLAGS_1 and e.value & 0x1:          # DF_1_NOW
            now = True
    out["relro"] = ("full" if now else "partial") if has_relro else "none"
    out["stripped"] = b.get_section(".symtab") is None
    needed = any(e.tag == tags.NEEDED for e in b.dynamic_entries)
    out["static"] = not b.has_interpreter and not needed
    out["debug_info"] = b.get_section(".debug_info") is not None
    comment = b.get_section(".comment")
    if comment is not None:
        # Every distinct entry, in order: objects built by different toolchains
        # each leave one (e.g. the CRT's and the program's).
        entries = []
        for raw in bytes(comment.content).split(b"\x00"):
            text = raw.decode("utf-8", "replace").strip()
            if text and text not in entries:
                entries.append(text)
        if entries:
            out["compiler"] = " ".join(entries)
    return out


def _pe(p, b):
    import lief
    chars = b.optional_header.dll_characteristics_lists
    flags = lief.PE.OptionalHeader.DLL_CHARACTERISTICS
    out = {"canary": bool(b.has_configuration and b.load_configuration.security_cookie),
           "debug_info": bool(b.has_debug)}
    out["nx"] = flags.NX_COMPAT in chars
    out["pie"] = flags.DYNAMIC_BASE in chars
    return out


def properties(path):
    import lief_helpers as L
    p = L.Parsed(path)
    b = p.bin
    out = {"entry": hex(b.entrypoint)}
    if p.format in ("elf", "macho"):
        out["nx"] = bool(b.has_nx)
        out["pie"] = bool(b.is_pie)
    if p.format == "elf":
        out.update(_elf(p, b))
    elif p.format == "pe":
        out.update(_pe(p, b))
    elif p.format == "macho":
        out["canary"] = any(i["name"] in ("__stack_chk_fail", "__stack_chk_guard") for i in p.imports())
    return out


@xbin.plugin(
    name="lief_properties",
    category=CATEGORY,
    display_name="LIEF Properties",
    description="Reports the binary's hardening and build properties: entry, NX, PIE, canary, fortify, RELRO, stripped, static, debug info, compiler."
)
class LiefPropertiesWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if requested_goals and CATEGORY not in requested_goals:
            return
        props = properties(binary_path)
        posted = sum(xbin.post_result(item_key=k, data={"value": v}, confidence=0.95) for k, v in props.items())
        print(f"[SUCCESS] LIEF posted {posted} properties for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()

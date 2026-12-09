import os

import xbin

CATEGORY = "function_prototype"
_PASS_THROUGH = {"DW_TAG_restrict_type", "DW_TAG_atomic_type", "DW_TAG_immutable_type", "DW_TAG_shared_type"}


def _owner(die, name):
    """The DIE that holds attribute ``name`` for ``die``, following
    DW_AT_abstract_origin and DW_AT_specification (an out-of-line instance of
    an inline function, or the definition of a declaration, keeps its name and
    type there)."""
    for _ in range(8):
        if die is None or name in die.attributes:
            return die
        die = _origin(die)
    return None


def _origin(die):
    for link in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if link in die.attributes:
            return die.get_DIE_from_attribute(link)
    return None


def _attr(die, name):
    owner = _owner(die, name)
    return owner.attributes[name] if owner is not None else None


def _name(die):
    a = _attr(die, "DW_AT_name")
    return a.value.decode("utf-8", "replace") if a else None


def _type_of(die):
    owner = _owner(die, "DW_AT_type")
    return owner.get_DIE_from_attribute("DW_AT_type") if owner is not None else None


def ctype(die, depth=0):
    """A type DIE as C text: ``const char *``, ``struct point *``, ``int (*)()``."""
    if die is None:
        return "void"
    if depth > 12:
        return "unknown"
    tag, name = die.tag, _name(die)
    inner = _type_of(die)
    if tag in ("DW_TAG_base_type", "DW_TAG_typedef", "DW_TAG_unspecified_type"):
        return name or "unknown"
    if tag in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
        if inner is not None and inner.tag == "DW_TAG_subroutine_type":
            return f"{ctype(_type_of(inner), depth + 1)} (*)()"
        return ctype(inner, depth + 1) + " *"
    if tag == "DW_TAG_const_type":
        return "const " + ctype(inner, depth + 1)
    if tag == "DW_TAG_volatile_type":
        return "volatile " + ctype(inner, depth + 1)
    if tag in _PASS_THROUGH:
        return ctype(inner, depth + 1)
    if tag == "DW_TAG_structure_type":
        return f"struct {name or '<anonymous>'}"
    if tag == "DW_TAG_union_type":
        return f"union {name or '<anonymous>'}"
    if tag == "DW_TAG_class_type":
        return f"class {name or '<anonymous>'}"
    if tag == "DW_TAG_enumeration_type":
        return f"enum {name or '<anonymous>'}"
    if tag == "DW_TAG_array_type":
        return ctype(inner, depth + 1) + " []"
    if tag == "DW_TAG_subroutine_type":
        return f"{ctype(inner, depth + 1)} ()"
    return name or "unknown"


def _low_pc(die):
    a = die.attributes.get("DW_AT_low_pc")
    if a is None:
        return None
    if a.form.startswith("DW_FORM_addrx"):            # DWARF 5 address index
        return die.dwarfinfo.get_addr(die.cu, a.value)
    return a.value


def prototypes(path):
    """``(entry address, data)`` for each function with code in the binary."""
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info():
            return []
        thumb = elf["e_machine"] == "EM_ARM"
        dwarf = elf.get_dwarf_info()
        out = {}
        for cu in dwarf.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_subprogram" or "DW_AT_declaration" in die.attributes:
                    continue
                low = _low_pc(die)
                if not low:
                    continue
                children = list(die.iter_children())
                origin = _origin(die)
                if origin is not None and not any(c.tag == "DW_TAG_formal_parameter" for c in children):
                    children = list(origin.iter_children())
                params = [{"name": _name(c), "type": ctype(_type_of(c))} for c in children
                          if c.tag == "DW_TAG_formal_parameter"]
                for p in params:
                    if p["name"] is None:
                        del p["name"]
                variadic = any(c.tag == "DW_TAG_unspecified_parameters" for c in children)
                ret = ctype(_type_of(die))
                name = _name(die) or f"fcn_{low:x}"
                shown = [f"{p['type']} {p.get('name', '')}".strip() for p in params] + (["..."] if variadic else [])
                data = {"return_type": ret, "parameters": params, "variadic": variadic,
                        "noreturn": _attr(die, "DW_AT_noreturn") is not None,
                        "declaration": f"{ret} {name}({', '.join(shown) or 'void'})",
                        "source": "debug_info", "name_hint": name}
                out.setdefault(hex(low & ~1 if thumb else low), data)
        return sorted(out.items(), key=lambda kv: int(kv[0], 16))


@xbin.plugin(
    name="dwarf_prototype",
    category=CATEGORY,
    display_name="DWARF Prototypes",
    description="Reads each function's declared prototype from the binary's DWARF debug information."
)
class DwarfPrototypeWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        if requested_goals and CATEGORY not in requested_goals:
            return
        found = prototypes(binary_path)
        posted = sum(xbin.post_result(item_key=k, data=d, confidence=0.99) for k, d in found)
        note = "" if found else " (no DWARF debug information)"
        print(f"[SUCCESS] posted {posted} declared prototypes for {os.path.basename(binary_path)}{note}")


if __name__ == "__main__":
    xbin.start_worker()

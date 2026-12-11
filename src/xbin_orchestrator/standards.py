"""xbin's standard result formats for the known analysis categories.

Tools in one category compete only if they say the same thing the same way. This
module is the single definition of that contract: the orchestrator enforces it
on every ``PostResult``, the SDK exposes it to plugins (``xbin.check_result``),
``GET /api/v1/standards`` publishes it, and ``docs/result_formats.md`` explains
it. It is pure stdlib on purpose -- it ships inside every plugin image with the
SDK -- and, like the rest of the core, names no tool: it describes analyses.

Every known category answers one question about one *item*, and says what
its items are (``ITEM_KINDS``):

* **item_key** names the item in canonical form. For a ``function`` (the
  function's entry address) and an ``address`` (any address in the binary)
  that is lowercase hex, ``0x`` prefix, no zero padding (``0x401000``); for a
  ``symbol`` the symbol name without an ELF version suffix (``printf``, not
  ``printf@GLIBC_2.2.5``); for a ``property`` a name from the category's
  vocabulary (``pie``). The orchestrator normalizes what it receives
  (``0x00401000`` -> ``0x401000``, ints too), so results from different tools
  about one item land on one item.
* **data** is a JSON object. Each category defines its fields, and of those its
  **claim**: what the tool asserts. Two results with the same claim are the
  same hypothesis -- the second tool is added as another producer -- however
  their evidence (names, explanations, raw tool output) differs. Fields beyond
  the standard ones are allowed and kept.

Problems come in two strengths. An **error** -- a missing or malformed key or
claim, which would make results incomparable -- gets the result rejected (or,
with ``XBIN_SCHEMA_MODE=warn``, accepted and flagged). A **warning** -- a
malformed descriptive field -- never blocks; it is recorded on the hypothesis.

Most categories are **compared**: tools that make the same claim corroborate
each other and different claims compete. A few results are renderings, not
claims -- two decompilers never print the same text, and neither is wrong --
so their category is not compared: each tool's result stands as an
alternative, never as a conflict, and the planner does not ask other tools to
re-check it.

A category not listed here has no standard: anything goes, and the whole
payload is the claim.
"""
import hashlib

try:
    from . import evidence as _evidence
except ImportError:          # imported as a top-level module (orchestrator / SDK path setups)
    import evidence as _evidence
import json
import re

FORMAT_VERSION = 1

# A category's claim identity version. Bumped when the claim (and so the
# hypothesis id) of existing results changes meaning; the board then drops an
# item's old hypotheses and the stamps on them rather than mixing identities.
# decompilation v2: exact source text plus language (v1 collapsed whitespace,
# merging e.g. `"a  b"` with `"a b"`).
CLAIM_VERSIONS = {"decompilation": 2}


def claim_version(category):
    return CLAIM_VERSIONS.get(category, 1)

ITEM_KINDS = {
    "function": "function entry address: lowercase 0x-hex, no zero padding",
    "address": "an address in the binary: lowercase 0x-hex, no zero padding",
    "symbol": "a symbol name, without an ELF version suffix (printf, not printf@GLIBC_2.2.5)",
    "property": "a property name from the category's vocabulary",
}

EDGE_TYPES = ("jump", "fallthrough", "call", "return", "other")
EXPRESSION_FORMATS = ("smt2", "sympy", "python", "c", "julia", "text")
MODEL_TYPES = ("float32", "float64", "int8", "int16", "int32", "int64",
               "uint8", "uint16", "uint32", "uint64", "bool")
TYPE_CLASSES = ("void", "int", "float", "pointer", "aggregate", "unknown")
STRING_ENCODINGS = ("ascii", "utf8", "utf16le", "utf16be", "utf32le", "utf32be")
BRANCH_KINDS = ("jump_table", "indirect_jump", "indirect_call", "tail_call")
PROTOTYPE_SOURCES = ("debug_info", "decompiler", "inferred", "library")


def canonical_address(value):
    """``0x``-prefixed lowercase hex without padding, or ``None`` if ``value``
    is not an address (a non-negative int, or a ``0x`` hex string)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return hex(value) if value >= 0 else None
    if isinstance(value, str):
        s = value.strip().lower()
        if s.startswith("0x") and len(s) > 2:
            try:
                return hex(int(s, 16))
            except ValueError:
                return None
    return None


_VERSION_SUFFIX = re.compile(r"@{1,2}[A-Za-z][\w.]*$")


def canonical_symbol(value):
    """A symbol name without surrounding space or an ELF version suffix
    (``printf@GLIBC_2.2.5`` -> ``printf``; a PE ``_f@8`` is kept), or
    ``None`` if ``value`` is not a name."""
    if not isinstance(value, str):
        return None
    name = _VERSION_SUFFIX.sub("", value.strip())
    return name or None


def _present(value):
    return value is not None and value != "" and value != [] and value != {}


# --------------------------------------------------------------------------- #
# Field types: (value) -> (normalized value, problem or None)
# --------------------------------------------------------------------------- #
def _address(v):
    a = canonical_address(v)
    return (a, None) if a else (v, "must be an address (non-negative int or 0x-hex string)")


def _count(v):
    ok = isinstance(v, int) and not isinstance(v, bool) and v >= 0
    return (v, None) if ok else (v, "must be a non-negative integer")


def _text(v):
    return (v, None) if isinstance(v, str) and v.strip() else (v, "must be a non-empty string")


def _expression(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v), None               # a constant is an expression too
    return _text(v)


def _list(v):
    return (v, None) if isinstance(v, list) else (v, "must be a list")


def _bool(v):
    return (v, None) if isinstance(v, bool) else (v, "must be true or false")


def _addresses(v):
    """A list of addresses, as a sorted list of canonical addresses without
    duplicates (so two tools listing the same set state the same claim)."""
    if not isinstance(v, list):
        return v, "must be a list of addresses"
    out = set()
    for i, a in enumerate(v):
        c = canonical_address(a)
        if c is None:
            return v, f"[{i}] must be an address"
        out.add(c)
    return sorted(out, key=lambda a: int(a, 16)), None


def _any(v):
    return v, None


def _one_of(choices):
    def check(v):
        return (v, None) if v in choices else (v, f"must be one of {', '.join(choices)}")
    return check


class Field:
    """``strict`` fields are part of the key or claim: a bad value is an error.
    The rest are evidence: a bad value is a warning and is kept as sent.
    ``empty_ok``: an empty list is an answer (no parameters, no callees), not
    "not given"."""

    def __init__(self, check, type_name, doc, required=False, strict=False, empty_ok=False):
        self.check, self.type_name, self.doc = check, type_name, doc
        self.required, self.strict, self.empty_ok = required, strict or required, empty_ok


class Category:
    """One known analysis: the question, what its items are (``item``, one of
    ``ITEM_KINDS``; ``vocabulary`` names the properties of a ``property``
    category), its fields and its claim. ``compared=False`` marks results that
    are renderings rather than claims (see the module docstring)."""

    def __init__(self, name, question, fields, claim, claim_doc, normalize=None,
                 item="function", compared=True, vocabulary=None):
        self.name, self.question, self.fields = name, question, fields
        self._claim, self.claim_doc, self._normalize = claim, claim_doc, normalize
        self.item, self.compared, self.vocabulary = item, compared, vocabulary or {}

    def claim(self, data, item_key=None):
        if self._claim is _cfg_claim:
            return _cfg_claim(data, canonical_address(item_key))
        return self._claim(data)

    def describe(self):
        out = {
            "question": self.question,
            "item": self.item,
            "item_key": ITEM_KINDS[self.item],
            "compared": self.compared,
            "claim": self.claim_doc,
            "fields": {k: {"type": f.type_name, "required": f.required, "doc": f.doc}
                       for k, f in self.fields.items()},
        }
        if self.vocabulary:
            out["vocabulary"] = {k: doc for k, (_check, doc) in self.vocabulary.items()}
        return out


def _pick(*names):
    return lambda data: {k: data[k] for k in names if _present(data.get(k))}


# -- function_boundary ------------------------------------------------------ #
def _boundary(key, data, errors, warnings):
    start = int(key, 16)
    end, size = data.get("end"), data.get("size")
    if end is None and size is None:
        errors.append("one of `end` or `size` is required")
    elif end is None:
        data["end"] = hex(start + size)
    elif int(end, 16) < start:
        errors.append(f"`end` ({end}) is below the function's start ({key})")
    elif size is None:
        data["size"] = int(end, 16) - start
    elif int(end, 16) != start + size:
        errors.append(f"`end` ({end}) != start ({key}) + `size` ({size})")


# -- cfg_generation --------------------------------------------------------- #
def _cfg(key, data, errors, warnings):
    nodes, edges = data["nodes"], data.get("edges", [])
    out_nodes = {}
    for i, n in enumerate(nodes):
        nid = canonical_address(n.get("id")) if isinstance(n, dict) else None
        if not nid:
            errors.append(f"nodes[{i}].id must be a basic-block address")
            continue
        node = dict(n, id=nid)
        if node.get("size") is not None and _count(node["size"])[1]:
            warnings.append(f"nodes[{i}].size must be a non-negative integer")
        out_nodes[nid] = node
    out_edges = {}
    for i, e in enumerate(edges):
        src = canonical_address(e.get("source")) if isinstance(e, dict) else None
        dst = canonical_address(e.get("target")) if isinstance(e, dict) else None
        if not (src and dst):
            errors.append(f"edges[{i}] needs `source` and `target` block addresses")
            continue
        edge = dict(e, source=src, target=dst)
        if edge.get("type") is not None and edge["type"] not in EDGE_TYPES:
            warnings.append(f"edges[{i}].type must be one of {', '.join(EDGE_TYPES)}")
        out_edges[(int(src, 16), int(dst, 16), str(edge.get("type") or ""))] = edge
    if key not in out_nodes and not errors:
        errors.append(f"`nodes` must include the entry block {key}")
    # Canonical order, so two tools reporting the same graph state the same claim.
    data["nodes"] = [out_nodes[k] for k in sorted(out_nodes, key=lambda a: int(a, 16))]
    data["edges"] = [out_edges[k] for k in sorted(out_edges)]


def _cfg_claim(data, entry=None):
    """The graph's shape up to block-splitting conventions, so tools that see
    the same control flow agree: keep the blocks reachable from the entry, then
    merge straight-line chains (A's only successor is B and B's only
    predecessor is A) into their head. Tools differ on both -- whether a call
    ends a block, whether unreachable padding is listed -- and neither is a
    difference in the control flow."""
    nodes = [n["id"] for n in data.get("nodes", []) if isinstance(n, dict) and "id" in n]
    known = set(nodes)
    succ = {n: set() for n in nodes}
    for e in data.get("edges", []):
        if isinstance(e, dict) and e.get("source") in known and e.get("target") in known:
            succ[e["source"]].add(e["target"])
    entry = entry if entry in known else (nodes[0] if nodes else None)
    reach, todo = set(), [entry] if entry else []
    while todo:
        n = todo.pop()
        if n not in reach:
            reach.add(n)
            todo.extend(succ[n])
    succ = {n: {t for t in succ[n] if t in reach} for n in reach}
    pred = {n: set() for n in reach}
    for n, ts in succ.items():
        for t in ts:
            pred[t].add(n)
    for a in sorted(reach, key=lambda x: int(x, 16)):
        while a in succ and len(succ[a]) == 1:
            b = next(iter(succ[a]))
            if b == entry or b == a or len(pred[b]) != 1:
                break
            succ[a] = succ.pop(b)            # absorb b; a inherits b's successors
            for t in succ[a]:
                pred[t] = {a if p == b else p for p in pred[t]}
            pred.pop(b)
    order = lambda x: int(x, 16)
    return {"nodes": sorted(succ, key=order),
            "edges": sorted(([a, t] for a, ts in succ.items() for t in ts),
                            key=lambda p: (order(p[0]), order(p[1])))}


# -- equation_recovery ------------------------------------------------------ #
def _signals(value, label):
    if not isinstance(value, list) or not value:
        return f"`{label}` must be a non-empty list"
    for i, sig in enumerate(value):
        if not (isinstance(sig, dict) and isinstance(sig.get("name"), str) and sig["name"]):
            return f"{label}[{i}] needs a `name`"
        if sig.get("type") not in MODEL_TYPES:
            return f"{label}[{i}].type must be one of {', '.join(MODEL_TYPES)}"
    return None


def _model(v):
    """A mathematical model: what the function computes, as data. ``kind``
    names its shape (e.g. ``piecewise``, ``guarded_function``,
    ``state_transition``); ``inputs``/``outputs`` are typed signals; the rest
    is kind-specific and compared as a whole."""
    if not isinstance(v, dict):
        return v, "must be an object"
    if not (isinstance(v.get("kind"), str) and v["kind"]):
        return v, "needs a `kind`"
    for label in ("inputs", "outputs"):
        problem = _signals(v.get(label), label)
        if problem:
            return v, problem
    return v, None


FIDELITY = ("exact", "approximate")


def _programs(v):
    if not isinstance(v, list) or not v:
        return v, "must be a non-empty list of `{language, source, entry?, fidelity?, notes?}`"
    for i, prog in enumerate(v):
        if not (isinstance(prog, dict) and isinstance(prog.get("language"), str) and prog["language"]
                and isinstance(prog.get("source"), str) and prog["source"].strip()):
            return v, f"[{i}] needs `language` and `source`"
        if prog.get("fidelity") is not None and prog["fidelity"] not in FIDELITY:
            return v, f"[{i}].fidelity must be one of {', '.join(FIDELITY)}"
    return v, None


def _object(v):
    return (v, None) if isinstance(v, dict) else (v, "must be an object")


def _host_paths(value, found):
    if isinstance(value, str):
        if value.startswith("/") and "/" in value[1:]:
            found.append(value)
    elif isinstance(value, dict):
        for x in value.values():
            _host_paths(x, found)
    elif isinstance(value, list):
        for x in value:
            _host_paths(x, found)
    return found


def _equation(key, data, errors, warnings):
    if not any(_present(data.get(k)) for k in ("model", "recovered_expression", "explanation")):
        errors.append("one of `model`, `recovered_expression` or `explanation` is required")
    if isinstance(data.get("model"), dict):
        paths = _host_paths(data["model"], [])
        if paths:
            warnings.append(f"`model` contains host paths (e.g. {paths[0]!r}); a claim should be portable")


def _equation_claim(data):
    for field in ("model", "recovered_expression", "explanation"):
        if _present(data.get(field)):
            return {field: data[field]}
    return {}


def _explanation():
    return Field(_text, "string", "Free-form markdown explaining the result.")


def _known_function_fields():
    return {
        "known_function": Field(_text, "string", "Name of the known function this is.", required=True),
        "library": Field(_text, "string", "Library or signature set the name comes from."),
        "known_address": Field(_address, "address",
                               "Address of that function in the reference it was matched against."),
        "explanation": _explanation(),
    }


# -- function_prototype ----------------------------------------------------- #
_INT_WORDS = {"char", "short", "int", "long", "signed", "unsigned", "bool", "_bool", "enum",
              "size_t", "ssize_t", "ptrdiff_t", "off_t", "wchar_t", "char16_t", "char32_t",
              "byte", "word", "dword", "qword", "uint", "ulong", "ushort", "uchar", "sbyte",
              "sword", "sdword", "sqword", "longlong", "ulonglong"}
_INT_TYPEDEFS = {"pid_t", "uid_t", "gid_t", "time_t", "mode_t", "dev_t", "ino_t", "nlink_t", "socklen_t",
                 "clock_t", "useconds_t", "suseconds_t", "key_t", "id_t", "blksize_t", "blkcnt_t",
                 "intmax_t", "uintmax_t", "intptr_t", "uintptr_t", "wint_t", "sig_atomic_t", "off64_t",
                 "dword_ptr", "ulong_ptr", "long_ptr", "size_t", "bool_t", "errno_t", "hresult", "ntstatus"}
_HANDLES = {"handle", "hmodule", "hinstance", "hwnd", "hkey", "hdc", "hglobal", "hlocal", "hmenu", "hicon",
            "hbitmap", "hbrush", "hfont", "hcursor", "hrsrc", "hfile", "sc_handle", "lpvoid"}
_QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "register", "static", "extern", "inline"}


def type_class(ctype):
    """The class of a C type, one of ``TYPE_CLASSES`` -- what tools agree on
    even when they spell types differently (``int64_t``, ``long``,
    ``int64``). A type a tool could not determine (``undefined8``) is
    ``unknown``; so is a typedef this function cannot see through."""
    t = str(ctype or "").strip().lower()
    if not t:
        return "unknown"
    if any(c in t for c in "*[(") or re.fullmatch(r"(lp|p)c?(void|w?str|tstr|byte|dword)", t) or t in _HANDLES:
        return "pointer"                       # incl. Windows' LPVOID, PSTR, HANDLE, HMODULE
    words = [w for w in re.findall(r"[a-z_][a-z0-9_]*", t) if w not in _QUALIFIERS]
    if not words:
        return "unknown"
    if words == ["void"]:
        return "void"
    if words[0] == "enum":
        return "int"
    if words[0] in ("struct", "union", "class"):
        return "aggregate"
    if any(w in ("float", "double") or re.fullmatch(r"float\d+", w) for w in words):
        return "float"
    if all(w in _INT_WORDS or w in _INT_TYPEDEFS or re.fullmatch(r"_*u?int\d*(_t)?|[su]\d+|_*u?int\d+_t", w) for w in words):
        return "int"
    return "unknown"


def _parameters(v):
    if not isinstance(v, list):
        return v, "must be a list of `{name?, type, location?}`"
    for i, prm in enumerate(v):
        if not (isinstance(prm, dict) and isinstance(prm.get("type"), str) and prm["type"].strip()):
            return v, f"[{i}] needs a `type` (C type text)"
        if prm.get("class") is not None and prm["class"] not in TYPE_CLASSES:
            return v, f"[{i}].class must be one of {', '.join(TYPE_CLASSES)}"
    return v, None


def _prototype(key, data, errors, warnings):
    data["parameters"] = [dict(p, **{"class": p.get("class") or type_class(p["type"])})
                          for p in data.get("parameters", [])]
    data["return_class"] = type_class(data["return_type"])
    data.setdefault("variadic", False)


def _prototype_claim(data):
    return {"arity": len(data.get("parameters") or []), "variadic": bool(data.get("variadic"))}


# -- strings ---------------------------------------------------------------- #
def _string_value(v):
    return (v, None) if isinstance(v, str) and v else (v, "must be a non-empty string")


def _string(key, data, errors, warnings):
    if data.get("encoding") == "utf8" and data["value"].isascii():
        data["encoding"] = "ascii"               # one name for what both encodings store identically


# -- binary_properties ------------------------------------------------------ #
def _lower_text(v):
    v, problem = _text(v)
    return (v.strip().lower(), None) if problem is None else (v, problem)


PROPERTIES = {
    "entry": (_address, "address: the entry point"),
    "nx": (_bool, "bool: data is not executable"),
    "pie": (_bool, "bool: position-independent executable"),
    "canary": (_bool, "bool: stack canaries"),
    "fortify": (_bool, "bool: fortified libc calls (_FORTIFY_SOURCE)"),
    "relro": (_one_of(("none", "partial", "full")), "none | partial | full (ELF)"),
    "stripped": (_bool, "bool: no symbol table"),
    "static": (_bool, "bool: statically linked"),
    "debug_info": (_bool, "bool: carries debug information"),
    "compiler": (_lower_text, "string: the compiler that produced it"),
    "language": (_lower_text, "string: the source language (c, c++, rust, go, ...)"),
    "os": (_lower_text, "string: the target operating system or ABI"),
    "packer": (_lower_text, "string: the packer or protector, `none` if not packed"),
}


def _property(key, data, errors, warnings):
    check_value, _doc = PROPERTIES[key]
    value, problem = check_value(data["value"])
    if problem:
        errors.append(f"`value` of `{key}` {problem}")
    else:
        data["value"] = value


# -- function_capabilities -------------------------------------------------- #
def _capabilities(v):
    if not isinstance(v, list) or not v:
        return v, "must be a non-empty list of `{name, namespace?, attack?, mbc?}`"
    for i, cap in enumerate(v):
        if not (isinstance(cap, dict) and isinstance(cap.get("name"), str) and cap["name"].strip()):
            return v, f"[{i}] needs a `name`"
    return sorted(v, key=lambda c: c["name"].strip().lower()), None


def _capabilities_claim(data):
    return {"capabilities": sorted({c["name"].strip().lower() for c in data.get("capabilities") or []
                                    if isinstance(c, dict) and isinstance(c.get("name"), str)})}


CATEGORIES = {c.name: c for c in [
    Category(
        "function_boundary", "Where does this function start and end?",
        {"end": Field(_address, "address",
                      "Exclusive end address. Give `end`, `size` or both (they must agree).", strict=True),
         "size": Field(_count, "integer", "Size in bytes.", strict=True),
         "name_hint": Field(_text, "string", "The tool's own name for the function (not compared)."),
         "explanation": _explanation()},
        _pick("end"),
        "the extent (`end`): tools that agree where a function ends agree, whatever they call it",
        normalize=_boundary),
    Category(
        "cfg_generation", "What is this function's control-flow graph?",
        {"nodes": Field(_list, "list", "Basic blocks: `{id: <block address>, size?: int}`; "
                                       "must include the entry block.", required=True),
         "edges": Field(_list, "list", "Transfers: `{source, target: <block address>, type?: "
                                       + " | ".join(EDGE_TYPES) + "}`.", strict=True),
         "explanation": _explanation()},
        _cfg_claim,
        "the control flow: blocks reachable from the entry and their (source, target) pairs, with "
        "straight-line chains merged (so whether a call ends a block does not matter); order, sizes "
        "and edge types are not compared",
        normalize=_cfg),
    Category(
        "signature_matching", "Which known function is this?",
        _known_function_fields(), _pick("known_function"),
        "the name (`known_function`): tools naming the same function agree, whatever evidence they cite"),
    Category(
        "symbol_matching", "What is this function's symbol name?",
        _known_function_fields(), _pick("known_function"),
        "the name (`known_function`), as in signature_matching"),
    Category(
        "equation_recovery", "What does this function compute?",
        {"model": Field(_model, "model", "The mathematical model: `{kind, inputs, outputs, ...}` with typed "
                                         "signals (" + ", ".join(MODEL_TYPES) + "). The claim when given.",
                        strict=True),
         "programs": Field(_programs, "list", "Executable forms of the model: `[{language, source, entry, "
                                             "fidelity, notes}]`, `fidelity` being `exact` (reproduces the binary) "
                                             "or `approximate` (e.g. a float64 engineering model). Evidence, not compared."),
         "validation": Field(_object, "object", "How the model was checked (status, checks, error bounds). Evidence."),
         "recovered_expression": Field(_expression, "string", "The recovered expression, or a readable rendering "
                                       "of `model` (a number is accepted and stringified).",
                                       strict=True),
         "expression_format": Field(_one_of(EXPRESSION_FORMATS), "string",
                                    "Notation of `recovered_expression`: " + ", ".join(EXPRESSION_FORMATS) + "."),
         "explanation": Field(_text, "string", "Free-form markdown explaining the result. "
                                               "Give at least one of `model`, `recovered_expression` and `explanation`.",
                              strict=True)},
        _equation_claim,
        "the model when given, else the expression, else the explanation",
        normalize=_equation),
    Category(
        "function_prototype", "What is this function's signature?",
        {"return_type": Field(_text, "string", "C type of the return value; `void` for none.", required=True),
         "parameters": Field(_parameters, "list", "In order: `{name?, type: <C type>, class?, location?}`; "
                                                  "`[]` for none. `class` (" + ", ".join(TYPE_CLASSES) + ") is "
                                                  "derived from `type` when not given; `location` is where the "
                                                  "ABI passes it (e.g. `register:rdi`, `stack:+8`).",
                             required=True, empty_ok=True),
         "variadic": Field(_bool, "bool", "Takes a variable argument list (`...`).", strict=True),
         "calling_convention": Field(_text, "string", "e.g. `cdecl`, `sysv`, `ms`, `aapcs`."),
         "noreturn": Field(_bool, "bool", "Never returns."),
         "declaration": Field(_text, "string", "The prototype as a C declaration."),
         "source": Field(_one_of(PROTOTYPE_SOURCES), "string",
                         "Where it comes from: " + ", ".join(PROTOTYPE_SOURCES) + "."),
         "explanation": _explanation()},
        _prototype_claim,
        "the shape: how many parameters (`arity`) and whether it is `variadic`. Tools spell and "
        "guess types differently (`long`, `int64_t`, `undefined8`), and a tool that cannot tell "
        "a return value from none still names a type, so types are evidence: the return type's "
        "and each parameter's `class` are kept for readers",
        normalize=_prototype),
    Category(
        "call_graph", "Which functions does this function call?",
        {"callees": Field(_addresses, "list", "Entry addresses of the functions it calls directly "
                                              "(an import's stub counts as a function); `[]` for none.",
                          required=True, empty_ok=True),
         "indirect_calls": Field(_count, "integer", "How many calls go through a register or memory."),
         "names": Field(_object, "object", "The tool's names for callees: `{address: name}`. Not compared."),
         "explanation": _explanation()},
        _pick("callees"),
        "the set of direct callees (`callees`); order and names are not compared"),
    Category(
        "decompilation", "What is this function, as source code?",
        {"source": Field(_text, "string", "The decompiled function.", required=True),
         "language": Field(_text, "string", "Language of `source`; `c` when not given."),
         "explanation": _explanation()},
        lambda data: {"source": str(data.get("source", "")),
                      "language": str(data.get("language") or "c").strip().lower()},
        "not compared: each tool's text is an alternative rendering, never a conflict; identity "
        "is the exact text and its language (whitespace inside a literal or a comment's line "
        "breaks can change meaning, so none is normalized away)",
        compared=False),
    Category(
        "function_capabilities", "What behaviour does this function implement?",
        {"capabilities": Field(_capabilities, "list", "`{name, namespace?, attack?: [technique], mbc?: "
                                                     "[behavior]}`, e.g. `{name: \"encrypt data using RC4\", "
                                                     "namespace: \"data-manipulation/encryption/rc4\"}`.",
                               required=True),
         "explanation": _explanation()},
        _capabilities_claim,
        "the set of capability names, case ignored"),
    Category(
        "indirect_branch", "Where can this indirect jump or call go?",
        {"targets": Field(_addresses, "list", "Every address the branch can transfer to.", required=True),
         "kind": Field(_one_of(BRANCH_KINDS), "string", ", ".join(BRANCH_KINDS) + "."),
         "function": Field(_address, "address", "Entry of the function the branch is in."),
         "table": Field(_address, "address", "Address of the jump table, if it is one."),
         "explanation": _explanation()},
        _pick("targets"),
        "the set of targets (`targets`)",
        item="address"),
    Category(
        "strings", "What string is stored at this address?",
        {"value": Field(_string_value, "string", "The decoded string, without its terminator.", required=True),
         "encoding": Field(_one_of(STRING_ENCODINGS), "string", ", ".join(STRING_ENCODINGS) + "; a `utf8` "
                                                                "string that is plain ASCII is `ascii`.",
                           required=True),
         "length": Field(_count, "integer", "Length in characters."),
         "section": Field(_text, "string", "The section it is in."),
         "referenced_by": Field(_addresses, "list", "Addresses of the code that references it."),
         "explanation": _explanation()},
        _pick("value", "encoding"),
        "the decoded `value` and its `encoding`",
        normalize=_string, item="address"),
    Category(
        "imports", "Does this binary import this symbol, and from where?",
        {"library": Field(_lower_text, "string", "The library it is imported from, when the format says."),
         "kind": Field(_one_of(("function", "data")), "string", "`function` or `data`."),
         "address": Field(_address, "address", "Where the binary refers to it: its PLT stub, GOT or IAT slot."),
         "ordinal": Field(_count, "integer", "Import by ordinal (PE)."),
         "version": Field(_text, "string", "The symbol version it requires (ELF)."),
         "explanation": _explanation()},
        lambda data: {},
        "that the binary imports the name (the item); library, kind and slot are evidence, since "
        "formats and tools record them differently",
        item="symbol"),
    Category(
        "exports", "Where is this exported symbol?",
        {"address": Field(_address, "address", "The symbol's address.", required=True),
         "kind": Field(_one_of(("function", "data")), "string", "`function` or `data`."),
         "size": Field(_count, "integer", "Size in bytes."),
         "ordinal": Field(_count, "integer", "Export ordinal (PE)."),
         "explanation": _explanation()},
        _pick("address"),
        "the `address`. Exports are what the binary offers to the dynamic linker (ELF dynamic symbols, the "
        "PE export directory, Mach-O exports), not every global in its symbol table",
        item="symbol"),
    Category(
        "binary_properties", "What is this property of the binary?",
        {"value": Field(_any, "value", "The property's value; its type is set by the property.", required=True),
         "explanation": _explanation()},
        _pick("value"),
        "the `value`",
        normalize=_property, item="property", vocabulary=PROPERTIES),
]}


class Checked:
    """The outcome of checking one result: canonical ``item_key`` and
    ``data``, plus ``errors`` (result is not comparable) and ``warnings``."""

    def __init__(self, item_key, data, errors, warnings):
        self.item_key, self.data, self.errors, self.warnings = item_key, data, errors, warnings

    def __iter__(self):  # (item_key, data, errors), for terse callers
        return iter((self.item_key, self.data, self.errors))


_KEY_PROBLEMS = {
    "function": "must be the function's entry address (0x-hex)",
    "address": "must be an address (0x-hex)",
    "symbol": "must be a symbol name",
    "property": "must name a property",
}


def canonical_key(category, item_key):
    """``item_key`` in canonical form for ``category``'s kind of item, or
    ``None`` if it is not one. A category without a standard keeps any key."""
    cat = CATEGORIES.get(category)
    if cat is None:
        return item_key
    if cat.item in ("function", "address"):
        return canonical_address(item_key)
    if cat.item == "symbol":
        return canonical_symbol(item_key)
    name = item_key.strip().lower() if isinstance(item_key, str) else None
    return name if name in cat.vocabulary else None


def check(category, item_key, data):
    """Validate a result against its category's standard and put it in
    canonical form. With no standard for ``category`` the inputs come back
    unchanged and without problems."""
    cat = CATEGORIES.get(category)
    if cat is None:
        return Checked(item_key, data, [], [])
    errors, warnings = [], []
    key = canonical_key(category, item_key)
    if key is None:
        problem = _KEY_PROBLEMS[cat.item]
        if cat.item == "property":
            problem += f" ({', '.join(cat.vocabulary)})"
        errors.append(f"item_key {item_key!r} {problem}")
    if not isinstance(data, dict):
        return Checked(key or item_key, data, errors + ["data must be a JSON object"], warnings)
    data = dict(data)
    for name, field in cat.fields.items():
        value = data.get(name)
        if field.empty_ok and value == []:
            continue                      # an empty answer, not a missing one
        if not _present(value):
            if field.required:
                errors.append(f"`{name}` is required")
            data.pop(name, None)          # null / "" / [] mean "not given"
            continue
        normalized, problem = field.check(value)
        if problem is None:
            data[name] = normalized
        else:
            (errors if field.strict else warnings).append(f"`{name}` {problem}")
            if field.strict:
                data.pop(name)            # don't let a bad value into the claim
    if key and not errors and cat._normalize:
        cat._normalize(key, data, errors, warnings)
    return Checked(key or item_key, data, errors, warnings)


def normalize(category, item_key, data):
    """``check`` as a tuple: ``(item_key, data, errors)``."""
    return tuple(check(category, item_key, data))


def claim(category, data, item_key=None):
    """The part of ``data`` that identifies the hypothesis about ``item_key``."""
    cat = CATEGORIES.get(category)
    return cat.claim(data, item_key) if cat and isinstance(data, dict) else data


def hypothesis_id(category, data, item_key=None):
    """A hypothesis is identified by its claim: equal claims, one hypothesis."""
    blob = json.dumps(claim(category, data, item_key), sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:12]


def describe():
    """The standards as JSON-able data (served at ``/api/v1/standards``)."""
    return {"format_version": FORMAT_VERSION,
            "item_kinds": ITEM_KINDS,
            "categories": {name: c.describe() for name, c in CATEGORIES.items()}}


def compared(category):
    """Do results in ``category`` compete (see the module docstring)? True
    for a category without a standard: its whole payload is the claim."""
    cat = CATEGORIES.get(category)
    return cat is None or cat.compared


# --------------------------------------------------------------------------- #
# Reading results: the per-function view
# --------------------------------------------------------------------------- #
# What consumers get is decided here, once, from the standard alone: only the
# standard fields of each claim, never a tool's extras, and never a tool's name
# except as a producer or verifier. A downstream analysis built on it keeps
# working as tools are added, swapped or removed.
VIEW_VERSION = 1

# The standard keys of list-of-object fields: extras inside them are dropped too.
_NESTED_KEYS = {
    ("cfg_generation", "nodes"): ("id", "size"),
    ("cfg_generation", "edges"): ("source", "target", "type"),
    ("function_prototype", "parameters"): ("name", "type", "class", "location"),
    ("function_capabilities", "capabilities"): ("name", "namespace", "attack", "mbc"),
}
# Fields the standard derives during normalization, kept for readers.
_DERIVED = {"function_prototype": ("return_class",)}


def _standard_fields(category, data):
    cat = CATEGORIES[category]
    if not isinstance(data, dict):
        return {}
    names = list(cat.fields) + list(_DERIVED.get(category, ()))
    out = {k: data[k] for k in names
           if _present(data.get(k)) or (k in cat.fields and cat.fields[k].empty_ok and data.get(k) == [])}
    for (c, field), keys in _NESTED_KEYS.items():
        if c == category and isinstance(out.get(field), list):
            out[field] = [{k: x[k] for k in keys if k in x} for x in out[field] if isinstance(x, dict)]
    return out


def _answer(category, hyp, stamps):
    on_it = [s for s in stamps if s.get("target_id") == hyp.get("id")]
    payloads = hyp.get("payloads") or {}
    out = {
        "id": hyp.get("id"),
        "claim": _standard_fields(category, hyp.get("data")),
        "score": hyp.get("score", 0.0),
        "base_score": hyp.get("base_score", hyp.get("score", 0.0)),
        "confidence": hyp.get("raw_conf", 0.0),
        "producers": hyp.get("producers") or [hyp.get("backend")],
        # The exact payload this answer serves (its standard fields are
        # `claim`), and how many distinct payloads share the claim.
        "payload": hyp.get("selected_payload"),
        "payload_variants": max(1, len(payloads)),
        # Kept for compatibility: who stamped PASS / FAIL at all. These are
        # "checks passed / failed", not "verified": see `verification`.
        "verified_by": sorted({s.get("verifier_name") for s in on_it if s.get("verdict") == "PASS"}),
        "rejected_by": sorted({s.get("verifier_name") for s in on_it if s.get("verdict") == "FAIL"}),
        "verification": _evidence.verification(hyp, stamps),
    }
    if hyp.get("rank_basis"):
        out["rank_basis"] = hyp["rank_basis"]
    return out


def finding(category, state):
    """One category's answer about one function: the leading claim, the
    item's status, and the competing claims, all in standard fields only.
    Hypotheses that break the format (accepted in warn mode) are left out."""
    stamps = state.get("verifications") or []
    hyps = [h for h in state.get("hypotheses") or [] if not h.get("schema_errors")]
    if not hyps:
        return None
    answers = [_answer(category, h, stamps) for h in hyps]
    contradicted = [a for a in answers if a["verification"]["contradicted"]]
    return {"status": state.get("status"), "best": answers[0], "alternatives": answers[1:],
            # Not a ranking: whether any candidate survived the checks. When
            # every one was contradicted none is served as "verified" -- the
            # best is just the least-bad by score.
            "checks": {"contradicted_candidates": len(contradicted),
                       "all_contradicted": bool(answers) and len(contradicted) == len(answers),
                       "conflicts": sorted({p for a in answers for p in a["verification"]["conflicts"]})}}


def _key_order(kind):
    if kind in ("function", "address"):
        return lambda k: (int(k, 16), k)
    return lambda k: (0, k)


def function_view(boards, binary=None, verification=None):
    """The view of a binary in the known categories.

    ``boards`` maps category -> {item_key: item state}, as stored on the
    blackboard. With ``binary`` (a binary record with an ``id``), only items
    about that binary are included. Returns ``{"view_version",
    "format_version", "binary", "functions", "items"}``:

    * ``functions``: ``[{"address", "findings": {category: finding}}]``, one
      record per function address joining every per-function category, in
      address order;
    * ``items``: the other categories (addresses, symbols, properties),
      ``{category: [{"key", **finding}]}`` in key order.

    Each answer carries ``verification`` (evidence.verification): what was
    checked, with what effect. ``verification`` (the argument) is the plan's
    verification progress, reported as the view's ``verification``: while it
    is still running, an answer with no checks yet is ``pending`` rather than
    ``absent``."""
    by_address, items = {}, {}
    binary_id = (binary or {}).get("id")
    for category, cat in CATEGORIES.items():
        for item_key, state in (boards.get(category) or {}).items():
            key = canonical_key(category, item_key)
            if key is None or not isinstance(state, dict):
                continue
            if binary_id and state.get("binary_id") not in (binary_id, None, ""):
                continue
            f = finding(category, state)
            if not f:
                continue
            if cat.item == "function":
                by_address.setdefault(key, {})[category] = f
            else:
                items.setdefault(category, []).append(dict(key=key, **f))
    for category, found in items.items():
        order = _key_order(CATEGORIES[category].item)
        found.sort(key=lambda f: order(f["key"]))
    if verification and verification.get("state") in ("pending", "running"):
        for f in [f for fs in by_address.values() for f in fs.values()] + [f for fs in items.values() for f in fs]:
            for answer in [f["best"]] + f["alternatives"]:
                if answer["verification"]["state"] == "absent":
                    answer["verification"]["state"] = "pending"
    return {
        "view_version": VIEW_VERSION,
        "format_version": FORMAT_VERSION,
        "binary": binary,
        "functions": [{"address": a, "findings": by_address[a]}
                      for a in sorted(by_address, key=lambda a: int(a, 16))],
        "items": items,
        "verification": verification or {"state": "unknown"},
    }

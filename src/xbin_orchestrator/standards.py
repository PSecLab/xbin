"""xbin's standard result formats for the known analysis categories.

Tools in one category compete only if they say the same thing the same way. This
module is the single definition of that contract: the orchestrator enforces it
on every ``PostResult``, the SDK exposes it to plugins (``xbin.check_result``),
``GET /api/v1/standards`` publishes it, and ``docs/result_formats.md`` explains
it. It is pure stdlib on purpose -- it ships inside every plugin image with the
SDK -- and, like the rest of the core, names no tool: it describes analyses.

Every known category answers a question *about one function*, so:

* **item_key** is the function's entry address in canonical form: lowercase
  hex, ``0x`` prefix, no zero padding (``0x401000``). The orchestrator
  normalizes what it receives (``0x00401000`` -> ``0x401000``, ints too), so
  results from different tools about one function land on one item.
* **data** is a JSON object. Each category defines its fields, and of those its
  **claim**: what the tool asserts. Two results with the same claim are the
  same hypothesis -- the second tool is added as another producer -- however
  their evidence (names, explanations, raw tool output) differs. Fields beyond
  the standard ones are allowed and kept.

Problems come in two strengths. An **error** -- a missing or malformed key or
claim, which would make results incomparable -- gets the result rejected (or,
with ``XBIN_SCHEMA_MODE=warn``, accepted and flagged). A **warning** -- a
malformed descriptive field -- never blocks; it is recorded on the hypothesis.

A category not listed here has no standard: anything goes, and the whole
payload is the claim.
"""
import hashlib
import json

FORMAT_VERSION = 1

EDGE_TYPES = ("jump", "fallthrough", "call", "return", "other")
EXPRESSION_FORMATS = ("smt2", "sympy", "python", "c", "julia", "text")
MODEL_TYPES = ("float32", "float64", "int8", "int16", "int32", "int64",
               "uint8", "uint16", "uint32", "uint64", "bool")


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


def _one_of(choices):
    def check(v):
        return (v, None) if v in choices else (v, f"must be one of {', '.join(choices)}")
    return check


class Field:
    """``strict`` fields are part of the key or claim: a bad value is an error.
    The rest are evidence: a bad value is a warning and is kept as sent."""

    def __init__(self, check, type_name, doc, required=False, strict=False):
        self.check, self.type_name, self.doc = check, type_name, doc
        self.required, self.strict = required, strict or required


class Category:
    def __init__(self, name, question, fields, claim, claim_doc, normalize=None):
        self.name, self.question, self.fields = name, question, fields
        self._claim, self.claim_doc, self._normalize = claim, claim_doc, normalize

    def claim(self, data, item_key=None):
        if self._claim is _cfg_claim:
            return _cfg_claim(data, canonical_address(item_key))
        return self._claim(data)

    def describe(self):
        return {
            "question": self.question,
            "item_key": "function entry address",
            "claim": self.claim_doc,
            "fields": {k: {"type": f.type_name, "required": f.required, "doc": f.doc}
                       for k, f in self.fields.items()},
        }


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
]}


class Checked:
    """The outcome of checking one result: canonical ``item_key`` and
    ``data``, plus ``errors`` (result is not comparable) and ``warnings``."""

    def __init__(self, item_key, data, errors, warnings):
        self.item_key, self.data, self.errors, self.warnings = item_key, data, errors, warnings

    def __iter__(self):  # (item_key, data, errors), for terse callers
        return iter((self.item_key, self.data, self.errors))


def check(category, item_key, data):
    """Validate a result against its category's standard and put it in
    canonical form. With no standard for ``category`` the inputs come back
    unchanged and without problems."""
    cat = CATEGORIES.get(category)
    if cat is None:
        return Checked(item_key, data, [], [])
    errors, warnings = [], []
    key = canonical_address(item_key)
    if key is None:
        errors.append(f"item_key {item_key!r} must be the function's entry address (0x-hex)")
    if not isinstance(data, dict):
        return Checked(key or item_key, data, errors + ["data must be a JSON object"], warnings)
    data = dict(data)
    for name, field in cat.fields.items():
        value = data.get(name)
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
            "item_key": "function entry address: lowercase 0x-hex, no zero padding",
            "categories": {name: c.describe() for name, c in CATEGORIES.items()}}


# --------------------------------------------------------------------------- #
# Reading results: the per-function view
# --------------------------------------------------------------------------- #
# What consumers get is decided here, once, from the standard alone: only the
# standard fields of each claim, never a tool's extras, and never a tool's name
# except as a producer or verifier. A downstream analysis built on it keeps
# working as tools are added, swapped or removed.
VIEW_VERSION = 1

_CFG_NODE_KEYS = ("id", "size")
_CFG_EDGE_KEYS = ("source", "target", "type")


def _standard_fields(category, data):
    cat = CATEGORIES[category]
    out = {k: data[k] for k in cat.fields if isinstance(data, dict) and _present(data.get(k))}
    if category == "cfg_generation":
        out["nodes"] = [{k: n[k] for k in _CFG_NODE_KEYS if k in n}
                        for n in out.get("nodes", []) if isinstance(n, dict)]
        out["edges"] = [{k: e[k] for k in _CFG_EDGE_KEYS if k in e}
                        for e in out.get("edges", []) if isinstance(e, dict)]
    return out


def _answer(category, hyp, stamps):
    on_it = [s for s in stamps if s.get("target_id") == hyp.get("id")]
    return {
        "id": hyp.get("id"),
        "claim": _standard_fields(category, hyp.get("data")),
        "score": hyp.get("score", 0.0),
        "confidence": hyp.get("raw_conf", 0.0),
        "producers": hyp.get("producers") or [hyp.get("backend")],
        "verified_by": sorted({s.get("verifier_name") for s in on_it if s.get("verdict") == "PASS"}),
        "rejected_by": sorted({s.get("verifier_name") for s in on_it if s.get("verdict") == "FAIL"}),
    }


def finding(category, state):
    """One category's answer about one function: the leading claim, the
    item's status, and the competing claims, all in standard fields only.
    Hypotheses that break the format (accepted in warn mode) are left out."""
    stamps = state.get("verifications") or []
    hyps = [h for h in state.get("hypotheses") or [] if not h.get("schema_errors")]
    if not hyps:
        return None
    answers = [_answer(category, h, stamps) for h in hyps]
    return {"status": state.get("status"), "best": answers[0], "alternatives": answers[1:]}


def function_view(boards, binary=None):
    """The per-function view of the known categories.

    ``boards`` maps category -> {item_key: item state}, as stored on the
    blackboard. With ``binary`` (a binary record with an ``id``), only items
    about that binary are included. Returns ``{"view_version", "format_version",
    "binary", "functions": [{"address", "findings": {category: finding}}]}``,
    functions in address order."""
    by_address = {}
    binary_id = (binary or {}).get("id")
    for category in CATEGORIES:
        for item_key, state in (boards.get(category) or {}).items():
            address = canonical_address(item_key)
            if address is None or not isinstance(state, dict):
                continue
            if binary_id and state.get("binary_id") not in (binary_id, None, ""):
                continue
            f = finding(category, state)
            if f:
                by_address.setdefault(address, {})[category] = f
    return {
        "view_version": VIEW_VERSION,
        "format_version": FORMAT_VERSION,
        "binary": binary,
        "functions": [{"address": a, "findings": by_address[a]}
                      for a in sorted(by_address, key=lambda a: int(a, 16))],
    }

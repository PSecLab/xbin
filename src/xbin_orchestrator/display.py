"""How a hypothesis's ``result_data`` reads to people -- without the core
knowing any category's schema.

Plugins declare presentation per category under ``[display.<category>]`` in
``xbin-plugin.toml`` (parsed by ``plugin_manifest.manifest_display``):

``headline``
    Ordered templates for the one-line text on the results table. The first one
    that renders wins; with none, the result shows as a short JSON preview.
``prompt``
    Ordered templates for the prompt the ``/summary`` endpoint sends to the LLM
    endpoint. The first one that renders wins; with none, ``/summary`` returns
    the headline and calls nothing.
``details``
    Which ``result_data`` fields the details view lists, in order, with labels.
    With none, every non-empty field is listed under its own name.

Template syntax: ``{field}`` is the top-level ``result_data`` field;
``{field|section:Heading}`` is the prose under a markdown ``Heading`` in that
field (else its first prose line); ``{{`` and ``}}`` are literal braces. A
template *renders* only if every field it names -- and every field in its
``requires`` list -- is present and non-empty, which is how an ordered list
expresses fallbacks.

Competing declarations: several plugins may declare the same category. For each
of ``headline``/``prompt``/``details`` the core uses the declaration made by the
backend that produced the hypothesis being shown, else the first one found in
discovery order.
"""
import json
import re

_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{([A-Za-z0-9_]+)(?:\|section:([^{}]*))?\}")

DETAIL_LIMIT = 2000      # cap per undeclared field; a CFG's node list is not prose


def _text(value):
    """Plain text for a result_data value; '' when there is nothing to show."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        return ", ".join(t for t in (_text(v) for v in value) if t)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True) if value else ""
    return str(value)


def _truncate(text, limit):
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _heading_text(line):
    return line.lstrip("#* ").rstrip(":*# ").strip()


def _is_heading(line):
    if line.startswith("#"):
        return True
    if line.startswith("**") and line.rstrip().endswith(("**", ":")):
        return True
    # A short line ending in a colon ("Explanation:") reads as a heading too.
    return line.endswith(":") and len(line.split()) <= 5


def markdown_section(text, heading):
    """The prose under ``heading`` in markdown ``text``, joined onto one line.

    Matches any line containing ``heading`` (case-insensitive) and collects the
    lines after it up to the next heading or blank line following content.
    Falls back to the first non-heading line when the heading is absent."""
    lines = [ln.strip() for ln in text.replace("\r", "").split("\n")]
    want = heading.strip().lower()
    collected, capturing = [], False
    if want:
        for ln in lines:
            if not capturing:
                if want in _heading_text(ln).lower():
                    capturing = True
                continue
            if not ln:
                if collected:
                    break
                continue
            if _is_heading(ln):
                break
            collected.append(ln.lstrip("-* ").strip())
    out = " ".join(collected).strip()
    if not out:
        out = next((ln.lstrip("-* ").strip() for ln in lines if ln and not _is_heading(ln)), "")
    return out.replace("**", "").strip()


def render(template, data, requires=()):
    """Fill ``template`` from ``data``'s fields, or ``None`` if it does not
    apply: ``data`` is not an object, or a named/required field is empty."""
    if not isinstance(data, dict):
        return None
    if any(not _text(data.get(f)) for f in requires):
        return None
    missing = False

    def substitute(m):
        nonlocal missing
        token = m.group(0)
        if token == "{{":
            return "{"
        if token == "}}":
            return "}"
        text = _text(data.get(m.group(1)))
        if text and m.group(2) is not None:
            text = markdown_section(text, m.group(2))
        if not text:
            missing = True
        return text

    out = _PLACEHOLDER.sub(substitute, template).strip()
    return None if missing or not out else out


def first_rendered(rules, data):
    for rule in rules or ():
        text = render(rule["template"], data, rule.get("requires", ()))
        if text:
            return text
    return None


def preview(data):
    """Schema-free one-liner for a result nothing declared a headline for."""
    if data is None:
        return ""
    if isinstance(data, str):
        return _truncate(data.strip(), 200)
    return _truncate(json.dumps(data), 80)


def resolve(specs, category, backend):
    """The effective declaration for ``backend``'s hypothesis in ``category``:
    per key, the backend's own declaration, else the first sibling's."""
    entries = specs.get(category) or []
    resolved = {}
    for key in ("headline", "prompt", "details"):
        own = next((spec[key] for name, spec in entries if name == backend and key in spec), None)
        resolved[key] = own if own is not None else next(
            (spec[key] for _name, spec in entries if key in spec), None)
    return resolved


def headline(spec, data):
    return first_rendered(spec.get("headline"), data) or preview(data)


def prompt(spec, data):
    return first_rendered(spec.get("prompt"), data)


def details(spec, data):
    """``[[label, text], ...]`` for the details view."""
    if not isinstance(data, dict):
        text = preview(data) if not isinstance(data, str) else data.strip()
        return [["Result", text]] if text else []
    declared = spec.get("details")
    if declared:
        return [[label, _text(data.get(field))] for field, label in declared if _text(data.get(field))]
    return [[key, _truncate(_text(value), DETAIL_LIMIT)] for key, value in data.items() if _text(value)]

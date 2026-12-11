"""xbin-report: what is known about a binary and each of its functions.

A downstream application of xbin's standard result format, and deliberately
nothing more: it reads only ``client.functions()`` -- the per-function view
built from the known categories' standard fields -- and never a tool's name,
a tool's extra fields or a plugin's display declaration. If it ever needs
something the view does not carry, the standard is missing it.

    xbin-report                         # current binary, as a table
    xbin-report --disputed              # only functions the tools disagree on
    xbin-report --json > a.out.json     # export the view
    xbin-report --load a.out.json       # report a saved export, offline
"""
import argparse
import os
import json
import sys
from dataclasses import asdict
from typing import Dict, List, Optional

from .client import XbinClient, parse_function_view
from .models import Function, FunctionView

# The questions, in report order, with a short label.
ABBR = {"function_boundary": "B", "cfg_generation": "C", "call_graph": "G", "function_prototype": "P",
        "signature_matching": "S", "symbol_matching": "Y", "function_capabilities": "K",
        "equation_recovery": "E", "decompilation": "D"}
QUESTIONS = [
    ("function_boundary", "boundary"),
    ("cfg_generation", "cfg"),
    ("call_graph", "calls"),
    ("function_prototype", "prototype"),
    ("signature_matching", "signature"),
    ("symbol_matching", "symbol"),
    ("function_capabilities", "capabilities"),
    ("equation_recovery", "equation"),
    ("decompilation", "decompiled"),
]
# The analyses that are not about one function, as summary lines.
ITEMS = [("imports", "imports"), ("exports", "exports"), ("strings", "strings"),
         ("indirect_branch", "resolved indirect branches")]


def summarize(view: FunctionView) -> Dict[str, object]:
    """Coverage and agreement over the whole binary."""
    fns = view.functions
    answered = {cat: sum(1 for f in fns if cat in f.findings) for cat, _ in QUESTIONS}
    corroborated = {cat: sum(1 for f in fns if cat in f.findings and len(f.findings[cat].best.producers) > 1)
                    for cat, _ in QUESTIONS}
    return {
        "functions": len(fns),
        "answered": answered,
        "corroborated": corroborated,           # best claim made by more than one tool
        "disputed": [f.address for f in fns if f.disputed],
        "named": sum(1 for f in fns if f.name),
    }


def _short(text: Optional[str], width: int) -> str:
    text = " ".join((text or "-").split())
    return text if len(text) <= width else text[:width - 3] + "..."


def _properties_line(view: FunctionView) -> Optional[str]:
    props = view.properties
    if not props:
        return None
    flags = [k for k in ("pie", "nx", "canary", "fortify", "stripped", "static", "debug_info") if k in props]
    parts = [f"{k}={'yes' if props[k] else 'no'}" for k in flags]
    parts += [f"{k}={props[k]}" for k in ("relro", "entry", "compiler", "language", "packer") if k in props]
    return "properties  " + "  ".join(parts)


def _items_line(view: FunctionView) -> Optional[str]:
    parts = []
    for cat, label in ITEMS:
        found = view.items.get(cat) or []
        if found:
            agreed = sum(1 for i in found if len(i.finding.best.producers) > 1)
            parts.append(f"{label} {len(found)} ({agreed} by >1 tool)")
    return "; ".join(parts) or None


def _cfg_cell(f: Function) -> str:
    cfg = f.cfg
    return f"{len(cfg.get('nodes', []))}b/{len(cfg.get('edges', []))}e" if cfg else "-"


def _notes(f: Function) -> str:
    notes = []
    for cat, label in QUESTIONS:
        finding = f.findings.get(cat)
        if not finding:
            continue
        if finding.disputed:
            notes.append(f"{label} disputed ({1 + len(finding.alternatives)} claims)")
        elif finding.alternatives:
            notes.append(f"{label}: {len(finding.alternatives)} weaker claim(s)")
        v = finding.best.verification
        if finding.all_contradicted:
            notes.append(f"{label}: every claim contradicted by checks")
        elif v.contradicted:
            notes.append(f"{label} contradicted ({', '.join(v.contradicted)})")
        elif v.supported:
            notes.append(f"{label} checks passed ({', '.join(v.supported)})")
        elif v.state in ("partial", "unavailable") and v.checks:
            notes.append(f"{label} checks {v.state}")
        if v.conflicts:
            notes.append(f"{label} conflicting evidence ({', '.join(v.conflicts)})")
    return "; ".join(notes)


def _verification_line(view: FunctionView) -> Optional[str]:
    """How much was checked, never "verified": counts of answers whose claim
    has passing checks, contradictions, or checks that could not decide."""
    passed = contradicted = undecided = 0
    for f in view.functions:
        for finding in f.findings.values():
            v = finding.best.verification
            passed += bool(v.supported and not v.contradicted)
            contradicted += bool(v.contradicted)
            undecided += v.state in ("partial", "unavailable") and not v.supported and not v.contradicted
    for found in view.items.values():
        for it in found:
            v = it.finding.best.verification
            passed += bool(v.supported and not v.contradicted)
            contradicted += bool(v.contradicted)
            undecided += v.state in ("partial", "unavailable") and not v.supported and not v.contradicted
    if not (passed or contradicted or undecided) and view.verification.state in ("unknown", "not_planned"):
        return None
    return (f"checks  {passed} answers with passing checks, {contradicted} contradicted, "
            f"{undecided} undecided (verification {view.verification.state})")


def _agreement(f: Function) -> str:
    """Tools behind each answered question's best claim, e.g. ``B2 C2 S1``."""
    return " ".join(f"{ABBR[cat]}{len(f.findings[cat].best.producers)}"
                    for cat, _ in QUESTIONS if cat in f.findings)


def render(view: FunctionView, functions: Optional[List[Function]] = None) -> str:
    fns = view.functions if functions is None else functions
    s = summarize(view)
    lines = []
    b = view.binary
    lines.append(f"binary  {b.filename}  sha256 {b.id[:16]}...  ({b.size} bytes)" if b else "binary  (unknown)")
    for extra in (_properties_line(view), _items_line(view), _verification_line(view)):
        if extra:
            lines.append(extra)
    lines.append(f"{s['functions']} functions; " + ", ".join(
        f"{label} {s['answered'][cat]} ({s['corroborated'][cat]} by >1 tool)"
        for cat, label in QUESTIONS if s["answered"][cat]) + f"; disputed {len(s['disputed'])}")
    lines.append("")
    header = ("ADDRESS", "END", "SIZE", "NAME", "PROTOTYPE", "CALLS", "CFG", "EQUATION", "TOOLS", "NOTES")
    rows = [header]
    for f in fns:
        proto = f.prototype
        shape = None if proto is None else (f"({len(proto.get('parameters') or [])} args"
                                            f"{', ...' if proto.get('variadic') else ''}) -> {proto.get('return_type')}")
        rows.append((f.address, f.end or "-", "-" if f.size is None else str(f.size), f.name or "-",
                     _short(shape, 30), "-" if f.callees is None else str(len(f.callees)), _cfg_cell(f),
                     _short(f.expression, 30), _agreement(f), _notes(f)))
    widths = [max(len(r[i]) for r in rows) for i in range(len(header) - 1)]
    for r in rows:
        lines.append("  ".join(c.ljust(w) for c, w in zip(r, widths)) + "  " + r[-1])
    lines.append("")
    lines.append("TOOLS: how many tools made each best claim (B boundary, C cfg, G calls, P prototype, "
                 "S signature, Y symbol, K capabilities, E equation, D decompiled)")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="xbin-report", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=os.getenv("XBIN_URL", "http://localhost:8000"),
                    help="orchestrator REST URL (default: $XBIN_URL or http://localhost:8000)")
    ap.add_argument("--binary", default=None, help="binary id (sha256); default: the current upload")
    ap.add_argument("--load", default=None, help="report a saved --json export instead of asking the orchestrator")
    ap.add_argument("--json", action="store_true", help="print the view as JSON (an export --load can read)")
    ap.add_argument("--disputed", action="store_true", help="only functions the tools disagree on")
    args = ap.parse_args(argv)

    if args.load:
        with open(args.load) as fh:
            view = parse_function_view(json.load(fh))
    else:
        view = XbinClient(url=args.url).functions(args.binary)

    if args.json:
        json.dump(asdict(view), sys.stdout, indent=2)
        print()
        return 0
    fns = [f for f in view.functions if f.disputed] if args.disputed else None
    print(render(view, fns))
    return 0


if __name__ == "__main__":
    sys.exit(main())

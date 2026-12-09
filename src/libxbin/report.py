"""xbin-report: what is known about each function of a binary.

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
import json
import sys
from dataclasses import asdict
from typing import Dict, List, Optional

from .client import XbinClient, parse_function_view
from .models import Function, FunctionView

# The questions, in report order, with a short label.
ABBR = {"function_boundary": "B", "cfg_generation": "C", "signature_matching": "S",
        "symbol_matching": "Y", "equation_recovery": "E"}
QUESTIONS = [
    ("function_boundary", "boundary"),
    ("cfg_generation", "cfg"),
    ("signature_matching", "signature"),
    ("symbol_matching", "symbol"),
    ("equation_recovery", "equation"),
]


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
        if finding.best.rejected_by:
            notes.append(f"{label} rejected by {len(finding.best.rejected_by)} verifier(s)")
    return "; ".join(notes)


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
    lines.append(f"{s['functions']} functions; " + ", ".join(
        f"{label} {s['answered'][cat]} ({s['corroborated'][cat]} by >1 tool)"
        for cat, label in QUESTIONS if s["answered"][cat]) + f"; disputed {len(s['disputed'])}")
    lines.append("")
    header = ("ADDRESS", "END", "SIZE", "NAME", "CFG", "EQUATION", "TOOLS", "NOTES")
    rows = [header]
    for f in fns:
        expr = f.expression or "-"
        rows.append((f.address, f.end or "-", "-" if f.size is None else str(f.size), f.name or "-",
                     _cfg_cell(f), expr if len(expr) <= 30 else expr[:27] + "...", _agreement(f), _notes(f)))
    widths = [max(len(r[i]) for r in rows) for i in range(len(header) - 1)]
    for r in rows:
        lines.append("  ".join(c.ljust(w) for c, w in zip(r, widths)) + "  " + r[-1])
    lines.append("")
    lines.append("TOOLS: how many tools made each best claim "
                 "(B boundary, C cfg, S signature, Y symbol, E equation)")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="xbin-report", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="http://localhost:8000", help="orchestrator REST URL")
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

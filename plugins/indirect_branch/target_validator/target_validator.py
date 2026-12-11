"""Indirect-branch verifier: run the original target computation.

For a proposed indirect jump it plans the slice from the enclosing function's
entry to the jump (``vtable.plan``): the bound on the index (a compare and a
branch away, or a mask), the argument the index derives from, and any other
roots. It then runs the original instructions at their original addresses
(unicorn) once per admitted index -- every index when there are at most 256 --
and records the destination the jump chose. Each candidate's target set is
checked against those destinations:

``branch.table_targets`` (claim: the target set)
    FAIL when an admitted index computes a destination the candidate omits.
    The witness is the index, the argument value it came from, the table
    reads and the destination. Unconditional only when the run started at the
    function entry from a free argument (any value is admissible under the
    call contract) and read only immutable memory; otherwise conditional.
    PASS when every index was run and the candidate lists every destination.
    Addresses a candidate lists that no index computes are reported, never
    refuted: another path may reach them.

Unsupported forms (indirect calls, pointers loaded from memory with no bound,
non-x86-64 code) abstain with the reason.
"""
import xbin

from vcheck import Neighbourhood, open_binary
from vreceipt import Budget, Clock, Unsupported, abstain, receipt
import vtable

CATEGORY = "indirect_branch"
VERSION = "1"
CHECK = "branch.table_targets"
PROP = "contains every computed target"


def _addr(v):
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 16)
    except (TypeError, ValueError):
        return None


def check_branch(img, dec, run, branch_pc, candidates, functions=(), profile="best_effort", seconds=5.0,
                 deadline=None):
    """``candidates``: ``[(hypothesis_id, targets)]``; ``functions``: entry
    addresses to try, most specific first. Returns
    ``[(hypothesis_id, verdict, receipt)]``."""
    clock = Clock()
    prov = {"image": img.context()}

    def everyone(verdict, r):
        r["cost"] = clock.cost()
        return [(hid, verdict, r) for hid, _ in candidates]

    if img.arch != "x86_64" or dec is None or run is None:
        return everyone("ABSTAIN", abstain(CHECK, VERSION, PROP, "UNSUPPORTED_ISA",
                                           f"slice execution supports x86-64 only (this binary: {img.arch})",
                                           provenance=prov))
    if profile == "preflight":
        insn = dec.decode(branch_pc)
        ok = insn is not None and (insn.is_jump() or insn.is_call()) and insn.direct_target() is None
        return everyone("ABSTAIN", receipt(f"{CHECK}.preflight", VERSION, "an indirect branch decodes here",
                                           "preflight", "none", f"{branch_pc:#x}: "
                                           + (insn.text() if insn else "no instruction"),
                                           "PREFLIGHT_OK" if ok else "NOT_AN_INDIRECT_BRANCH", provenance=prov))
    plan, problem = None, None
    for entry in dict.fromkeys(f for f in functions if f is not None):
        try:
            plan = vtable.plan(dec, branch_pc, entry)
            break
        except Unsupported as e:
            problem = e
            if e.reason_code != "BRANCH_NOT_REACHED":
                break
    if plan is None:
        if problem is None:
            problem = Unsupported("NO_FUNCTION_CONTEXT", "no enclosing function entry is known for this branch")
        return everyone("ABSTAIN", abstain(CHECK, VERSION, PROP, problem.reason_code, str(problem),
                                           method="slice_execution", provenance=prov))
    budget = Budget.for_check(seconds, deadline, execution_left=2 * len(plan.domain) + 4)
    prov = dict(prov, decoder=dec.version, executor=run.version, slice=plan.describe())
    cases, guard = vtable.execute(run, plan, budget)
    ok = [c for c in cases if c.status == "ok"]
    unresolved = [c for c in cases if c.status in ("unresolved", "default")]
    bad = [c for c in cases if c.status == "not_code"]
    enumerated = len(cases) == plan.domain_size
    coverage = {"indices_run": len(cases), "index_domain": plan.domain_size, "enumerated": enumerated,
                "unresolved_cases": len(unresolved), "distinct_targets": len({c.target for c in ok}),
                "budget_exhausted": len(cases) < len(plan.domain)}
    assumptions = ["the original code and read-only data are not modified at run time"]
    if plan.admissible:
        assumptions.append(f"the function at {plan.entry:#x} may be called with any value of {plan.root_reg} "
                           "(System V ordinary call)")
    if guard and guard["dispatched"]:
        return everyone("ABSTAIN", abstain(CHECK, VERSION, PROP, "BOUND_NOT_EFFECTIVE",
                                           f"index {guard['index']} past the bound still reached the jump: "
                                           f"{plan.bound_text} does not bound this dispatch",
                                           method="slice_execution", provenance=prov, coverage=coverage))
    if bad:
        c = bad[0]
        return everyone("ABSTAIN", abstain(CHECK, VERSION, PROP, "BOUND_ADMITS_NON_CODE",
                                           f"index {c.index} computes {c.target:#x}, outside executable code: the "
                                           "bound or slice does not describe this table", method="slice_execution",
                                           provenance=prov, coverage=coverage, witness=_case(plan, c)))
    observed = {}
    for c in ok:
        observed.setdefault(c.target, c)
    out = []
    for hid, targets in candidates:
        listed = {t for t in (_addr(x) for x in targets or ()) if t is not None}
        missing = [observed[t] for t in sorted(observed) if t not in listed]
        extra = sorted(listed - set(observed))
        common = dict(provenance=prov, coverage=coverage, assumptions=assumptions,
                      inputs={"branch": branch_pc, "targets": sorted(listed), "slice": plan.describe(),
                              "image": img.digest})
        note = (f"; it also lists {len(extra)} address(es) no admitted index computes ({', '.join(map(hex, extra[:4]))}"
                "), which this check cannot refute" if extra else "")
        if missing:
            c = missing[0]
            writable = any(rd["memory"] == "writable" for rd in c.reads)
            conditional = not plan.admissible or writable or c.origin != "synthetic_entry"
            root = (f"{plan.root_reg}={((c.index - plan.root_offset) & ((1 << plan.index_width) - 1)):#x}"
                    if plan.admissible else f"{plan.index_reg} forced to {c.index:#x} at the bound")
            r = receipt(CHECK, VERSION, PROP, "slice_execution", "contradiction",
                        f"running the original code with {root} (index {c.index}) jumps to {c.target:#x}, which this "
                        f"candidate omits ({len(missing)} computed target(s) missing){note}",
                        "COMPUTED_TARGET_MISSING", conditional=conditional,
                        witness=dict(_case(plan, c), missing=[hex(m.target) for m in missing][:16]),
                        origin=c.origin, **common)
            out.append((hid, "FAIL", r))
        elif enumerated and not unresolved and ok:
            r = receipt(CHECK, VERSION, PROP, "slice_execution", "support",
                        f"all {plan.domain_size} indices admitted by `{plan.bound_text}` were run; this candidate lists "
                        f"every destination they compute ({len(observed)} distinct){note}", "ALL_COMPUTED_TARGETS_LISTED",
                        witness={"targets": [hex(t) for t in sorted(observed)], "guard": guard,
                                 "first_case": _case(plan, ok[0])}, **common)
            out.append((hid, "PASS", r))
        else:
            why = ("indices were sampled, not enumerated" if not enumerated else
                   f"{len(unresolved)} case(s) did not resolve ({unresolved[0].detail})" if unresolved else
                   "no case reached the jump")
            out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "PARTIAL_COVERAGE",
                                                f"no computed target is missing, but {why}{note}",
                                                method="slice_execution", **common)))
    for _, _, r in out:
        r["cost"] = clock.cost("completed" if not coverage["budget_exhausted"] else "budget",
                               executions=len(cases) * 2)
    return out


def _case(plan, c):
    w = {"index": c.index, "target": hex(c.target) if c.target is not None else None, "reads": c.reads,
         "origin": c.origin, "start": hex(plan.start), "branch": hex(plan.branch_pc)}
    if plan.admissible:
        w["argument"] = {plan.root_reg: hex((c.index - plan.root_offset) & ((1 << plan.index_width) - 1))}
    if c.interventions:
        w["interventions"] = c.interventions
    return w


def enclosing_functions(img, pc, payload_functions=(), boundaries=None):
    """Candidate entries for ``pc``: the producers' ``function`` fields, then a
    sized function symbol covering it, then function_boundary items covering it."""
    out = [f for f in payload_functions if f is not None]
    for name, value, size, typ, bind, shndx in img.symbols:
        if typ == "STT_FUNC" and size and value <= pc < value + size:
            out.append(value)
    for key, item in (boundaries or {}).items():
        try:
            start = int(key, 16)
        except ValueError:
            continue
        for h in item.get("hypotheses") or []:
            end = _addr((h.get("data") or {}).get("end"))
            if end and start <= pc < end:
                out.append(start)
                break
    return out


@xbin.plugin(
    name="target_validator",
    category=CATEGORY,
    display_name="Indirect Target Validator",
    description="Runs the original jump-table computation for every admitted index and checks each proposed "
                "target set against the destinations it computes (x86-64).",
    is_validator=True,
)
class TargetValidator:
    def __init__(self):
        self.near = Neighbourhood()

    def on_verify(self, task):
        img, dec, run, problem = open_binary(task.binary_id, task.binary_path)
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        if img is None:
            r = abstain(CHECK, VERSION, PROP, problem[0], problem[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        pc = int(task.item_key, 16)
        funcs = [_addr((h.get("data") or {}).get("function")) for h in hyps]
        boundaries = self.near.items(xbin, "function_boundary", task.binary_id)
        rows = check_branch(img, dec, run, pc, [(h["id"], (h.get("data") or {}).get("targets")) for h in hyps],
                            enclosing_functions(img, pc, funcs, boundaries),
                            profile=task.profile.get("profile", "best_effort"), seconds=task.check_seconds,
                            deadline=task.deadline)
        for hid, verdict, r in rows:
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

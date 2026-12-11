"""Call-graph verifier: the direct calls a function's own code makes.

Two facts are established separately (x86-64 System V):

* **ownership** -- which call instructions this function executes with its
  own live frame: Function Interface Analysis from the entry (``vfia``). A
  call reached only past an earlier call counts once a later normal return
  through RA0 witnesses that the frame continued there; otherwise it is
  undecided, never attributed (code after ``__stack_chk_fail`` is the next
  function's).
  Code of a tail-called function is never this function's;
* **destination** -- the decoded displacement of each owned ``call``.

``calls.direct_callees`` (claim: the set of callees)
    FAIL when an owned direct call's destination is missing from the set.
    The witness is the call instruction, the frame it runs in and how it was
    reached. PASS when every path was followed and the set lists every owned
    direct callee. Listed callees no owned call reaches (tail jumps, other
    functions' calls, indirect calls) are reported, never refuted.
"""
import xbin

from vcheck import open_binary
from vfia import Analyzer
from vreceipt import Budget, Clock, abstain, receipt

CATEGORY = "call_graph"
VERSION = "1"
CHECK = "calls.direct_callees"
PROP = "every direct call the function's own code makes is listed"


def _int(v):
    try:
        return v if isinstance(v, int) else int(str(v), 16)
    except ValueError:
        return None


def owned_calls(dec, entry, budget, limits=(2_000, 1_024)):
    """``(required, undecided, result)``: owned direct calls as
    ``{target: call_site_info}`` and calls whose ownership is not established."""
    an = Analyzer(dec, max_steps=limits[0], max_states=limits[1])
    res = an.run(entry, budget, region=(entry, entry + 0x10000))
    proven = {}

    def noreturn(t):
        """Proven never to return: the callee's own analysis is complete and
        finds no return and no tail transfer (unknown callees, e.g. PLT stubs,
        are not proven either way)."""
        if t is None:
            return False
        if t not in proven:
            r = Analyzer(dec, max_steps=2_000).run(t, budget, region=(t, t + 0x10000))
            proven[t] = r.complete and not r.returns and not r.tails and not r.unresolved
        return proven[t]

    calls = sorted((pc, o) for pc, o in res.owned.items() if "call_target" in o and "size" in o)
    required, undecided = {}, []
    for pc, o in calls:
        target = _int(o["call_target"]) if o.get("call_target") else None
        if target is None:
            continue                                   # indirect call
        insn = dec.decode(pc)
        basis = o.get("basis")
        # Past a call, the frame is only known to continue once a later normal
        # return through RA0 witnesses it (``grounded``): code after a call that
        # never returns (``__stack_chk_fail``) is the next function's.
        ok = res.grounded(pc) and not any(noreturn(_int(x["call_target"])) for p, x in calls
                                          if p < pc and x.get("call_target"))
        info = {"call": insn.text(), "frame": o.get("rsp"), "reached": basis}
        if ok:
            required.setdefault(target, info)
        else:
            undecided.append(dict(info, target=hex(target)))
    return required, undecided, res


def check_function(img, dec, entry, candidates, seconds=5.0, deadline=None, profile="best_effort"):
    clock = Clock()
    prov = {"image": img.context()}
    if img.arch != "x86_64" or dec is None:
        r = abstain(CHECK, VERSION, PROP, "UNSUPPORTED_ISA", f"call ownership needs x86-64 System V ({img.arch})",
                    provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    if profile == "preflight":
        ok = dec.decode(entry) is not None
        r = receipt(f"{CHECK}.preflight", VERSION, "the entry decodes", "preflight", "none",
                    f"{entry:#x} {'decodes' if ok else 'does not decode'}", "PREFLIGHT_OK" if ok else "ENTRY_NOT_CODE",
                    provenance=prov)
        return [(hid, "ABSTAIN", r) for hid, _ in candidates]
    budget = Budget.for_check(seconds, deadline)
    required, undecided, res = owned_calls(dec, entry, budget)
    prov = dict(prov, decoder=dec.version)
    coverage = {"owned_instructions": len(res.owned), "owned_direct_calls": len(required),
                "undecided_calls": undecided[:8], "complete": res.complete, "truncated": res.truncated,
                "unresolved": res.unresolved[:4]}
    assumptions = sorted(res.assumptions)
    out = []
    for hid, callees in candidates:
        listed = {c for c in (_int(x) for x in callees or ()) if c is not None}
        missing = sorted(t for t in required if t not in listed)
        extra = sorted(listed - set(required))
        note = (f"; it also lists {len(extra)} callee(s) no owned direct call reaches "
                f"({', '.join(map(hex, extra[:4]))}), not refuted" if extra else "")
        common = dict(provenance=prov, coverage=coverage, assumptions=assumptions,
                      inputs={"entry": entry, "callees": sorted(listed), "image": img.digest})
        if missing:
            t = missing[0]
            w = required[t]
            out.append((hid, "FAIL", receipt(
                CHECK, VERSION, PROP, "abstract_interpretation", "contradiction",
                f"`{w['call']}` runs in this function's own frame (rsp={w['frame']}, reached {w['reached']} from "
                f"{entry:#x}) and calls {t:#x}, which this set omits"
                + (f" ({len(missing)} callees missing)" if len(missing) > 1 else "") + note,
                "OWNED_CALL_MISSING", witness={"missing": [dict(required[m], target=hex(m)) for m in missing][:8]},
                **common)))
        elif res.complete and not undecided:
            out.append((hid, "PASS", receipt(
                CHECK, VERSION, PROP, "abstract_interpretation", "support",
                f"every path from {entry:#x} was followed; the set lists all {len(required)} direct callees "
                "its own code calls" + note, "ALL_OWNED_CALLS_LISTED",
                witness={"callees": {hex(t): w["call"] for t, w in sorted(required.items())}}, **common)))
        else:
            why = (f"{len(undecided)} call(s) follow a call not shown to return" if undecided else
                   res.truncated or (res.unresolved[0]["reason"] if res.unresolved else "incomplete"))
            out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "PARTIAL_OWNERSHIP",
                                                f"no owned direct callee is missing, but {why}" + note,
                                                method="abstract_interpretation", **common)))
    for _, _, r in out:
        r["cost"] = clock.cost(res.truncated or "completed", instructions=res.steps)
    return out


@xbin.plugin(
    name="call_validator",
    category=CATEGORY,
    display_name="Call Graph Validator",
    description="Checks each proposed callee set against the direct calls the function's own code makes "
                "(ownership by frame analysis, destination by decoding; x86-64).",
    is_validator=True,
)
class CallValidator:
    def on_verify(self, task):
        img, dec, run, problem = open_binary(task.binary_id, task.binary_path)
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        if img is None:
            r = abstain(CHECK, VERSION, PROP, problem[0], problem[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        rows = check_function(img, dec, int(task.item_key, 16),
                              [(h["id"], (h.get("data") or {}).get("callees")) for h in hyps],
                              seconds=task.check_seconds, deadline=task.deadline,
                              profile=task.profile.get("profile", "best_effort"))
        for hid, verdict, r in rows:
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

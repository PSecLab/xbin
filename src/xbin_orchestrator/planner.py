"""Which plugins analyse a binary, in what order, and what they are asked to improve.

Pure functions over plain dicts; the orchestrator stores the plan in Redis and
does the dispatching. Nothing here names a tool: a plugin is described by its
``spec`` -- category, role, and what its manifest declares it ``consumes``
(categories whose consensus it builds on) and ``accepts`` (binary formats and
architectures it can analyse).

**Planning.** The categories asked for -- every category some installed
plugin produces, when nothing is asked for -- plus, transitively, the
categories their producers consume. Every producer of those categories that
accepts the binary is a step; the rest are recorded as skipped, with why.
Verifiers and rankers of the planned categories are ``reactive`` steps: they
are started and react to results. A verifier or ranker that does not accept
the binary (``[accepts]``), or whose verification is disabled, is skipped.

**Verifying.** When the producers have finished a round, every live verifier
is asked to drain its checks for this binary (a ``verify`` RUN). It reports
how far it got -- ``complete``, ``partial`` (budget exhausted, some checks
unsupported), ``unavailable`` or ``failed`` -- and the plan records it per
round. Verification is bounded: a verifier that never reports is ``stopped``
by the orchestrator's watchdog, and one that is not running is
``unavailable``. Producer completion and verification completion are kept
apart (``summary``): a plan completes after its last round has been verified,
and ``producers_complete`` says when the producers alone were done.

**Ordering.** A producer runs once every producer of each category it consumes
has finished (done, failed or skipped), so it builds on their final consensus.
A dependency cycle is broken by releasing the waiting steps together.

**Improving.** When every producer has finished, the plan settles and the
blackboard is examined for items that need work:

* ``conflicted``: the leading claims are within the consensus margin;
* ``failed_verification``: the leading claim has a usable contradiction (a
  current, claim-scoped FAIL receipt; see ``evidence.contradicts_claim``) --
  whatever else passed -- or, for identity-free legacy stamps, a FAIL and no
  PASS. The request carries the failing checks and their witnesses;
* ``uncorroborated``: one tool made the only claim although other tools of the
  category ran on this binary.

Each producer of the category is then asked, in one batch, to re-examine those
items (``uncorroborated`` ones only by the tools that did not make the claim):
the worker's ``on_refine`` handler. A tool without one says so and is not asked
again. Every (step, item, reason) is asked at most once, and there are at most
``max_rounds`` rounds, so the loop always ends.
"""

try:
    from . import evidence
except ImportError:
    import evidence

TERMINAL = ("done", "failed", "skipped")
REASONS = ("conflicted", "failed_verification", "uncorroborated")
# How a verifier's drain of one round ended.
VERIFY_OUTCOMES = ("complete", "partial", "unavailable", "failed", "stopped", "event_driven")


def spec(name, category, *, is_validator=False, is_ranker=False, consumes=(), accepts=None, verification=None):
    role = "verifier" if is_validator else "ranker" if is_ranker else "producer"
    return {"key": f"{category}/{name}", "name": name, "category": category, "role": role,
            "consumes": [c for c in consumes if c], "accepts": accepts or {},
            "verification": verification or {}}


def accepts(spec_, facts):
    """``(True, None)`` or ``(False, why)``: can this plugin analyse a binary
    with these facts? An undeclared field accepts anything, and an architecture
    that could not be determined is not held against a plugin."""
    acc = spec_.get("accepts") or {}
    formats, arches = acc.get("formats") or [], acc.get("arches") or []
    fmt, arch = facts.get("format"), facts.get("arch")
    if formats and fmt not in formats:
        return False, f"handles {'/'.join(formats)} files; this binary is {fmt}"
    if arches and arch not in ("unknown", None) and arch not in arches:
        return False, f"handles {'/'.join(arches)}; this binary is {arch}"
    return True, None


def _step(s, state, reason=None):
    return {"name": s["name"], "category": s["category"], "role": s["role"],
            "consumes": list(s["consumes"]), "state": state, "reason": reason, "mode": None, "detail": None}


def build_plan(binary, requested, specs):
    """The plan for ``binary`` (a record with ``id`` and the facts ``format``
    and ``arch``) given the categories asked for and the installed plugins."""
    producers = {}
    for s in specs:
        if s["role"] == "producer":
            producers.setdefault(s["category"], []).append(s)
    requested = [c for c in (requested or []) if c]
    if requested:
        included = {c: "requested" for c in requested}
    else:
        included = {c: "everything (nothing requested)" for c in producers}
    steps, unserved = {}, {}
    queue = list(included)
    seen = set()
    while queue:
        cat = queue.pop(0)
        if cat in seen:
            continue
        seen.add(cat)
        usable = []
        for s in sorted(producers.get(cat, []), key=lambda s: s["key"]):
            ok, why = accepts(s, binary)
            steps[s["key"]] = _step(s, "waiting" if ok else "skipped", why)
            if ok:
                usable.append(s)
                for dep in s["consumes"]:
                    if dep not in included:
                        included[dep] = f"input of {s['key']}"
                    queue.append(dep)
        if not usable:
            unserved[cat] = ("no installed plugin produces it" if not producers.get(cat)
                             else "no installed plugin handles this binary")
    for s in sorted(specs, key=lambda s: s["key"]):
        if s["role"] != "producer" and s["category"] in included:
            ok, why = accepts(s, binary)
            if ok and (s.get("verification") or {}).get("enabled") is False:
                ok, why = False, "verification disabled"
            steps[s["key"]] = _step(s, "reactive" if ok else "skipped", why)
    return {"binary_id": binary.get("id", ""), "facts": {k: binary.get(k) for k in ("format", "arch", "bits", "endian")},
            "requested": requested, "categories": included, "unserved": unserved, "steps": steps,
            "round": 0, "phase": "analyzing", "asked": [], "verified_round": None}


def add_step(plan, s, state="waiting"):
    """A plugin that joined after planning (e.g. started by hand)."""
    plan["steps"][s["key"]] = _step(s, state if s["role"] == "producer" else
                                     "skipped" if state == "skipped" else "reactive")
    if state != "skipped":
        plan["categories"].setdefault(s["category"], f"joined: {s['key']}")
        plan["unserved"].pop(s["category"], None)


def ready(plan, key):
    """Every producer of each category this step consumes has finished."""
    st = plan["steps"][key]
    for dep in st["consumes"]:
        if dep == st["category"]:
            continue
        for other in plan["steps"].values():
            if other["category"] == dep and other["role"] == "producer" and other["state"] not in TERMINAL:
                return False
    return True


def runnable(plan):
    """Waiting steps whose inputs are complete. If none are, while nothing is
    running and something waits, the steps wait on each other: release them."""
    waiting = [k for k, st in plan["steps"].items() if st["state"] == "waiting"]
    out = [k for k in waiting if ready(plan, k)]
    if out or not waiting:
        return out
    busy = any(st["state"] in ("dispatched", "running") for st in plan["steps"].values())
    return [] if busy else waiting


def settled(plan):
    return all(st["state"] in TERMINAL for st in plan["steps"].values() if st["role"] == "producer")


def needs_work(plan, boards):
    """Items of the planned categories that need work, from ``boards``
    (category -> {item_key: item state}, this binary's items only):
    ``[{category, item_key, reasons, producers, claims}]``."""
    ran = {}
    for st in plan["steps"].values():
        if st["role"] == "producer" and st["state"] == "done":
            ran.setdefault(st["category"], set()).add(st["name"])
    out = []
    for cat in sorted(boards):
        if cat not in plan["categories"]:
            continue
        for key in sorted(boards[cat]):
            state = boards[cat][key]
            hyps = state.get("hypotheses") or []
            if not hyps:
                continue
            top = hyps[0]
            producers = top.get("producers") or [top.get("backend")]
            reasons = []
            if state.get("status") == "CONFLICTED":
                reasons.append("conflicted")
            stamps = state.get("verifications") or []
            failing = evidence.failing_checks(top, stamps)
            legacy = {v.get("verdict") for v in stamps if v.get("target_id") == top.get("id") and v.get("legacy", True)
                      and not v.get("receipt")}
            if failing or ("FAIL" in legacy and "PASS" not in legacy):
                reasons.append("failed_verification")
            if len(hyps) == 1 and len(producers) == 1 and ran.get(cat, set()) - set(producers):
                reasons.append("uncorroborated")
            if reasons:
                w = {"category": cat, "item_key": key, "reasons": reasons, "producers": producers,
                     "claims": [{"id": h.get("id"), "score": h.get("score"),
                                 "producers": h.get("producers") or [h.get("backend")]} for h in hyps[:5]]}
                if failing:
                    w["failing_checks"] = failing
                out.append(w)
    return out


def assign(plan, work, max_items=1000):
    """``{step_key: [item, ...]}``: what each producer is asked to re-examine.
    Records what was asked in ``plan["asked"]`` so nothing is asked twice."""
    asked = set(plan.get("asked") or [])
    out = {}
    for key, st in sorted(plan["steps"].items()):
        if st["role"] != "producer" or st["state"] != "done" or st.get("refines") is False:
            continue
        batch = []
        for w in work:
            if w["category"] != st["category"]:
                continue
            reasons = [r for r in w["reasons"]
                       if not (r == "uncorroborated" and st["name"] in w["producers"])
                       and f"{key}|{w['item_key']}|{r}" not in asked]
            if reasons:
                batch.append(dict(w, reasons=reasons))
            if len(batch) >= max_items:
                break
        if batch:
            out[key] = batch
            asked.update(f"{key}|{w['item_key']}|{r}" for w in batch for r in w["reasons"])
    plan["asked"] = sorted(asked)
    return out


def verifiers(plan):
    """Keys of the verifier steps that take part (not skipped)."""
    return sorted(k for k, st in plan["steps"].items() if st["role"] == "verifier" and st["state"] != "skipped")


def start_verification(plan, alive):
    """Begin verifying the current round: ``[step keys to send a verify RUN]``.
    A verifier that is not running is recorded ``unavailable`` at once."""
    out = []
    for key in verifiers(plan):
        st = plan["steps"][key]
        if key in alive:
            st["verify"] = {"round": plan["round"], "state": "dispatched"}
            out.append(key)
        else:
            st["verify"] = {"round": plan["round"], "state": "done", "outcome": "unavailable",
                            "detail": "verifier not running"}
    plan["phase"] = "verifying"
    return out


def record_verification(plan, key, outcome, detail=None, coverage=None):
    st = plan["steps"].get(key)
    if not st or st["role"] != "verifier":
        return False
    v = st.setdefault("verify", {"round": plan["round"]})
    v.update(state="done", outcome=outcome if outcome in VERIFY_OUTCOMES else "complete",
             detail=detail or None, coverage=coverage or v.get("coverage"))
    st.setdefault("verify_history", []).append({"round": v.get("round"), "outcome": v["outcome"]})
    return True


def verification_drained(plan):
    """Has every participating verifier finished the current round?"""
    for key in verifiers(plan):
        v = plan["steps"][key].get("verify") or {}
        if v.get("round") != plan["round"] or v.get("state") != "done":
            return False
    return True


def verification_state(plan):
    """``not_planned`` / ``pending`` / ``running`` / ``drained`` / ``partial``
    (some verifier stopped, ran out of budget or is unavailable)."""
    keys = verifiers(plan)
    if not keys:
        return "not_planned"
    vs = [plan["steps"][k].get("verify") or {} for k in keys]
    if not any(vs):
        return "pending"
    if not verification_drained(plan):
        return "running"
    if all(v.get("outcome") in ("complete", "event_driven") for v in vs):
        return "drained"
    return "partial"


def summary(plan):
    """Counts per step state, whether the plan is complete, and -- apart from
    that -- where verification stands."""
    counts = {}
    for st in plan["steps"].values():
        counts[st["state"]] = counts.get(st["state"], 0) + 1
    outcomes = {k: (plan["steps"][k].get("verify") or {}).get("outcome") for k in verifiers(plan)}
    return {"phase": plan["phase"], "round": plan["round"], "steps": counts,
            "complete": plan["phase"] == "complete",
            "producers_complete": settled(plan),
            "verification": {"state": verification_state(plan), "outcomes": outcomes}}

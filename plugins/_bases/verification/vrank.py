"""The initial ranking rule (docs/verification.md#ranking), shared by every
category's ranker plugin.

For each candidate ``c`` of one item:

* ``base[c]``: the producers' own score (the board's ``base_score``, never a
  previous ranker override), clamped to [0, 1];
* usable stamps: current (bound to the item's binary and context, not stale,
  not legacy, not an inconsistent duplicate), on the canonical claim
  (``claim``/``subclaim`` scope, not preflight), from a check the ranker's
  policy allowlists for this category;
* a **contradiction**: a usable FAIL with effect ``contradiction`` and no
  ``conditional`` marker;
* **support groups**: usable PASS/support stamps grouped by
  ``(check_id, property)`` -- the same experiment run on each candidate is one
  group, so ten cases of one experiment are one vote, not ten;
* **conflicts**: one check both supporting and contradicting the same
  candidate's property; that group is excluded from scoring and reported.

``S[c] = sum(w[g] * support[c,g]) / max(1, sum(w[g]))`` over the groups,
``gain[c] = 0.25 * (S[c] - min S)``, and the score is ``-1 + 0.25*base[c]``
for a contradicted candidate, else ``base[c] + gain[c]``. The number is a
ranking heuristic, not a probability.
"""
PREFLIGHT_METHODS = ("preflight", "schema", "format", "syntax", "metadata")
GAIN_CAP = 0.25


def _usable(stamp, item):
    r = stamp.get("receipt")
    if not isinstance(r, dict) or stamp.get("legacy") or stamp.get("stale") or stamp.get("inconsistent"):
        return False
    if item.get("binary_id") and stamp.get("binary_id") and stamp["binary_id"] != item["binary_id"]:
        return False
    if item.get("context_id") and stamp.get("context_id") and stamp["context_id"] != item["context_id"]:
        return False
    if (r.get("scope") or {}).get("kind") not in ("claim", "subclaim"):
        return False
    return (r.get("method") or "") not in PREFLIGHT_METHODS


def base_score(hyp):
    if hyp.get("base_score") is not None:
        b = float(hyp["base_score"])
    elif hyp.get("support"):
        doubt = 1.0
        for s in hyp["support"].values():
            doubt *= 1.0 - max(0.0, min(1.0, float(s or 0)))
        b = 1.0 - doubt
    else:
        b = float(hyp.get("raw_conf", hyp.get("score", 0.0)) or 0.0)
    return max(0.0, min(1.0, b))


def _row(stamp):
    r = stamp["receipt"]
    row = {"check_id": r.get("check_id"), "property": r.get("property"), "summary": r.get("summary"),
           "verifier": stamp.get("verifier_name"), "reason_code": r.get("reason_code")}
    if r.get("assumptions"):
        row["assumptions"] = r["assumptions"]
    return row


def rank(item, policy, cap=GAIN_CAP):
    """``policy``: ``{check_id: weight}``. Returns ``(scores, summary)``:
    ``scores[hyp_id] = (score, basis)``."""
    hyps = item.get("hypotheses") or []
    stamps = [s for s in item.get("verifications") or [] if _usable(s, item)
              and (s["receipt"].get("check_id") in policy)]
    by_hyp = {h["id"]: [s for s in stamps if s.get("target_id") == h["id"]] for h in hyps}
    groups, conflicts = {}, {}
    contradicted, supported = {}, {}
    for hid, ss in by_hyp.items():
        seen = {}
        for s in ss:
            r = s["receipt"]
            g = (r.get("check_id"), r.get("property"))
            eff = "contradiction" if (s.get("verdict") == "FAIL" and r.get("effect") == "contradiction"
                                      and not r.get("conditional")) else \
                  "support" if (s.get("verdict") == "PASS" and r.get("effect") == "support") else None
            if eff is None:
                continue
            seen.setdefault(g, {}).setdefault(eff, []).append(s)
        for g, effs in seen.items():
            if "contradiction" in effs and "support" in effs:
                conflicts.setdefault(hid, []).append({"check_id": g[0], "property": g[1]})
                continue
            if "contradiction" in effs:
                contradicted.setdefault(hid, []).append(_row(effs["contradiction"][0]))
            if "support" in effs:
                groups[g] = float(policy.get(g[0], 0.0))
                supported.setdefault(hid, set()).add(g)
    total = sum(w for w in groups.values())
    S = {h["id"]: (sum(groups[g] for g in supported.get(h["id"], ())) / max(1.0, total)) for h in hyps}
    low = min(S.values()) if S else 0.0
    scores = {}
    for h in hyps:
        hid, base = h["id"], base_score(h)
        gain = cap * (S[hid] - low)
        if hid in contradicted:
            score = -1.0 + cap * base
        else:
            score = base + gain
        basis = {"rule": "verification-8.1", "base": round(base, 3), "gain": round(gain, 3),
                 "contradicted_by": contradicted.get(hid, []),
                 "supported_by": [{"check_id": g[0], "property": g[1], "weight": groups[g]}
                                  for g in sorted(supported.get(hid, ()))],
                 "conflicts": conflicts.get(hid, [])}
        scores[hid] = (round(score, 3), basis)
    summary = {"candidates": len(hyps), "contradicted": len(contradicted),
               "all_contradicted": bool(hyps) and len(contradicted) == len(hyps),
               "conflicted": sorted({c["check_id"] for cs in conflicts.values() for c in cs})}
    return scores, summary


class RuleRanker:
    """Mixin for a ranker plugin: set ``POLICY`` (``{check_id: weight}``) and
    ``CATEGORY``; it recomputes the item from producer scores on every event
    and submits only what changed, under the item's binary, context and
    revision."""
    POLICY = {}
    CATEGORY = None

    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        import xbin
        if category != self.CATEGORY:
            return
        item = xbin.get_analysis(category, item_key)
        if not isinstance(item, dict) or not item.get("hypotheses"):
            return
        scores, summary = rank(item, self.POLICY)
        if not any(b["contradicted_by"] or b["supported_by"] or b["conflicts"] for _, b in scores.values()):
            return                      # nothing usable: leave the producers' ranking alone
        for hyp in item["hypotheses"]:
            score, basis = scores[hyp["id"]]
            basis["item"] = summary
            if abs(score - float(hyp.get("score", 0.0))) < 1e-3 and hyp.get("rank_basis") == basis:
                continue
            xbin.update_rank(item_key=item_key, target_id=hyp["id"], new_score=score,
                             binary_id=item.get("binary_id"), context_id=item.get("context_id"),
                             expected_revision=item.get("revision"), basis=basis)

from collections import Counter

import xbin

@xbin.plugin(
    name="boundary_ranker",
    category="function_boundary",
    display_name="Boundary Ranker",
    description="Ranks function boundary candidates based on verifier stamps and raw confidence.",
    is_ranker=True
)
class BoundaryRanker:
    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        if category != "function_boundary":
            return

        # Unlike a verifier, this ranker *wants* verification-triggered updates:
        # it boosts a hypothesis by its PASS-stamp count. So do not skip them --
        # just tolerate the fields they omit. `new_hypothesis` is None on those,
        # and `top_hypothesis` is None for an item with no hypotheses.
        if not top_hypothesis:
            return

        # Stamps are stored on the item (`verifications`, keyed by `target_id`),
        # not on the hypotheses the event carries, so read the item itself.
        item = xbin.get_analysis(category, item_key)
        if not isinstance(item, dict):
            return
        # Count verifiers, not stamps: tools that agree share one hypothesis, so
        # a verifier may see (and stamp) it again each time another producer joins.
        pass_counts = Counter(target for target, _ in {
            (v.get("target_id"), v.get("verifier_name"))
            for v in item.get("verifications", []) if v.get("verdict") == "PASS"})

        for hyp in item.get("hypotheses", []):
            v_count = pass_counts.get(hyp.get("id"), 0)
            # Nothing verified: leave the producer's weighted score alone rather
            # than overwriting it with the bare raw confidence.
            if not v_count:
                continue
            new_score = hyp.get("raw_conf", 1.0) + v_count * 0.5
            if v_count >= 2:
                new_score += 1.0
            if abs(new_score - hyp.get("score", 0)) > 0.01:
                print(f"[RANKER] Judging {item_key}/{hyp['id']}: {v_count} PASS verifiers -> New Score: {new_score}")
                xbin.update_rank(item_key=item_key, target_id=hyp["id"], new_score=new_score)

if __name__ == "__main__":
    xbin.start_worker()

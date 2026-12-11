"""Ranker for `indirect_branch`: the shared initial rule (vrank, docs/verification.md#ranking)
over this category's allowlisted checks.

Allowlisted: ``branch.table_targets`` (every target the bounded index
computes is listed) from ``target_validator``.

Each event recomputes the item from the producers' own scores, so repeated
events never compound; a candidate with a usable contradiction scores
``-1 + 0.25*base`` and sinks below every uncontradicted one, whatever its
other passes; support adds at most 0.25 over the least-supported candidate.
Updates carry the item's binary, context and revision, and a basis that says
which receipts moved the score.
"""
import xbin

from vrank import RuleRanker


@xbin.plugin(
    name="branch_ranker",
    category="indirect_branch",
    display_name="Indirect Branch Ranker",
    description="Ranks indirect_branch candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class BranchRanker(RuleRanker):
    CATEGORY = "indirect_branch"
    POLICY = {
        "branch.table_targets": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

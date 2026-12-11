"""Ranker for `function_boundary`: the shared initial rule (vrank, docs/verification.md#ranking)
over this category's allowlisted checks.

Allowlisted: ``boundary.entry`` (the start is an ordinary-call entry) and
``boundary.extent`` (the claimed ``end``), both from ``boundary_validator``.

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
    name="boundary_ranker",
    category="function_boundary",
    display_name="Boundary Ranker",
    description="Ranks function_boundary candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class BoundaryRanker(RuleRanker):
    CATEGORY = "function_boundary"
    POLICY = {
        "boundary.entry": 1.0,
        "boundary.extent": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

"""Ranker for `symbol_matching`: the shared initial rule (vrank, docs/verification.md#ranking)
over the claim-scoped checks of ``symbol_validator``. A candidate with a usable
contradiction scores ``-1 + 0.25*base``; support adds at most 0.25 over the
least-supported candidate; conditional, payload and field receipts move nothing.
"""
import xbin

from vrank import RuleRanker


@xbin.plugin(
    name="symbol_ranker",
    category="symbol_matching",
    display_name="Symbol Ranker",
    description="Ranks symbol_matching candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class SymbolRanker(RuleRanker):
    CATEGORY = "symbol_matching"
    POLICY = {
        "symbols.name": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

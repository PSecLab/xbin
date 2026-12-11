"""Ranker for `call_graph`: the shared initial rule (vrank, docs/verification.md#ranking)
over the claim-scoped checks of ``call_validator``. A candidate with a usable
contradiction scores ``-1 + 0.25*base``; support adds at most 0.25 over the
least-supported candidate; conditional, payload and field receipts move nothing.
"""
import xbin

from vrank import RuleRanker


@xbin.plugin(
    name="call_ranker",
    category="call_graph",
    display_name="Call Graph Ranker",
    description="Ranks call_graph candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class CallRanker(RuleRanker):
    CATEGORY = "call_graph"
    POLICY = {
        "calls.direct_callees": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

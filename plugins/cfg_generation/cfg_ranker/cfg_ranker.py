"""Ranker for `cfg_generation`: the shared initial rule (vrank, docs/verification.md#ranking)
over the claim-scoped checks of ``cfg_validator``. A candidate with a usable
contradiction scores ``-1 + 0.25*base``; support adds at most 0.25 over the
least-supported candidate; conditional, payload and field receipts move nothing.
"""
import xbin

from vrank import RuleRanker


@xbin.plugin(
    name="cfg_ranker",
    category="cfg_generation",
    display_name="CFG Ranker",
    description="Ranks cfg_generation candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class CfgRanker(RuleRanker):
    CATEGORY = "cfg_generation"
    POLICY = {
        "cfg.direct_transfers": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

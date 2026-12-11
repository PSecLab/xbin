"""Ranker for `strings`: the shared initial rule (vrank, docs/verification.md#ranking)
over the claim-scoped checks of ``string_validator``. A candidate with a usable
contradiction scores ``-1 + 0.25*base``; support adds at most 0.25 over the
least-supported candidate; conditional, payload and field receipts move nothing.
"""
import xbin

from vrank import RuleRanker


@xbin.plugin(
    name="string_ranker",
    category="strings",
    display_name="String Ranker",
    description="Ranks strings candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class StringRanker(RuleRanker):
    CATEGORY = "strings"
    POLICY = {
        "strings.bytes": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

"""Ranker for `binary_properties`: the shared initial rule (vrank, docs/verification.md#ranking)
over the claim-scoped checks of ``property_validator``. A candidate with a usable
contradiction scores ``-1 + 0.25*base``; support adds at most 0.25 over the
least-supported candidate; conditional, payload and field receipts move nothing.
"""
import xbin

from vrank import RuleRanker


@xbin.plugin(
    name="property_ranker",
    category="binary_properties",
    display_name="Property Ranker",
    description="Ranks binary_properties candidates from the producers' scores and the verifiers' receipts "
                "(contradicted candidates sink; checked support adds a bounded gain).",
    is_ranker=True,
)
class PropertyRanker(RuleRanker):
    CATEGORY = "binary_properties"
    POLICY = {
        "properties.entry": 1.0,
        "properties.pie": 1.0,
        "properties.nx": 1.0,
        "properties.relro": 1.0,
        "properties.canary": 1.0,
        "properties.fortify": 1.0,
        "properties.stripped": 1.0,
        "properties.static": 1.0,
        "properties.debug_info": 1.0,
        "properties.compiler": 1.0,
        "properties.os": 1.0,
    }


if __name__ == "__main__":
    xbin.start_worker()

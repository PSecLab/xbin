# `property_ranker` — binary_properties ranker

Applies the shared initial ranking rule (`vrank`,
[docs/verification.md](../../../docs/verification.md#ranking)) to `binary_properties`.
Allowlist (weight 1 each): `properties.entry`, `properties.pie`, `properties.nx`, `properties.relro`, `properties.canary`, `properties.fortify`, `properties.stripped`, `properties.static`, `properties.debug_info`, `properties.compiler`, `properties.os`, from [`property_validator`](../property_validator/README.md).

A candidate with a usable contradiction (current, claim- or subclaim-scoped,
unconditional) scores `-1 + 0.25*base` and sinks below every uncontradicted
candidate; otherwise it scores `base + 0.25*(S - min S)`, where `S` is the
weighted share of check groups supporting it. Conditional, payload- and
field-scoped, stale and preflight receipts move nothing; a check that both
supports and contradicts a candidate is a conflict and is left out. Updates
carry the item's binary, context and revision.

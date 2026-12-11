# `boundary_ranker` — function boundary ranker

Applies the shared initial ranking rule (`vrank`,
[docs/verification.md](../../../docs/verification.md#ranking)) to
`function_boundary`. Its allowlist is `boundary.entry` and `boundary.extent`
from [`boundary_validator`](../boundary_validator/README.md), each with weight 1.

Every event recomputes the item from the producers' own `base_score`:

- a candidate with a usable contradiction (current, claim-scoped,
  unconditional) scores `-1 + 0.25*base` and sinks below every
  uncontradicted candidate;
- otherwise it scores `base + 0.25*(S - min S)`, where `S` is the weighted
  share of check groups that support it. The same experiment run on each
  candidate counts as one group.

Conditional, payload-scoped, stale, preflight and unlisted receipts move
nothing. A check that both supports and contradicts the same candidate is
reported as a conflict and left out. When every candidate is contradicted, the
order is kept and `rank_basis.item.all_contradicted` says so; nothing is
called verified. Updates carry the item's binary, context and revision, so a
late rank is rejected as stale.

# `branch_ranker` — indirect branch ranker

Applies the shared initial ranking rule (`vrank`,
[docs/verification.md](../../../docs/verification.md#ranking)) to
`indirect_branch`. Its allowlist is `branch.table_targets` from
[`target_validator`](../target_validator/README.md), with weight 1.

A candidate that omits a target an admitted index computes, unconditionally,
scores `-1 + 0.25*base`. A candidate listing every computed target gains up to
0.25 over the least-supported one. Everything else keeps its producers' score.
See [`boundary_ranker`](../../function_boundary/boundary_ranker/README.md) for
the rule's details: conflicts, all-contradicted items, and stale-rank guards.

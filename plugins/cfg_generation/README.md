# `cfg_generation`

Plugins in this category answer **"what is this function's control flow?"**.
Each posts one graph per function, keyed by the function's entry address, in the
[standard format](../../docs/result_formats.md#cfg_generation-what-is-this-functions-control-flow-graph):
`nodes` (basic blocks) and `edges` (typed transfers), all at link-time addresses.
Tools whose graphs show the same control flow share one hypothesis; the
orchestrator scores the rest against each other.

| Plugin | Backend | Weight |
|---|---|---|
| [`angr/`](angr/README.md) | angr | 0.90 |
| [`radare/`](radare/README.md) | radare2 (r2pipe) | 0.85 |

Verified by [`cfg_validator/`](cfg_validator/README.md) (every direct transfer of the claimed
blocks must be an edge) and ranked by [`cfg_ranker/`](cfg_ranker/README.md).

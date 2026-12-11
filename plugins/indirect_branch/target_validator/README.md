# `target_validator` — indirect branch verifier

Checks each proposed `indirect_branch` target set by **running the original
target computation** (`vtable`, unicorn, x86-64). It runs on the verification
base image (`plugins/_bases/verification`).

1. **Plan.** It builds a local graph from the enclosing function's entry, taken
   from the producers' `function`, a sized symbol, or a `function_boundary`
   item. From the unique path into the jump it reads the **bound**: either a
   compare and a branch away (`cmp eax,3; ja default`) or a mask
   (`and edi,7`, the data bound).
2. **Index root.** When the index is a bijection of one argument register (mov,
   add/sub/lea by a constant), every index value comes from some argument
   value. Each case then starts at the function entry with that argument: a
   natural run under the call contract. Otherwise the index is forced at the
   bound and the result is conditional.
3. **Run.** Every admitted index is run (up to 256, otherwise a sample) through
   the original instructions at their original addresses. Each case runs twice
   with different fillings of the other roots; a destination that changes with
   them is unresolved. One index past a compare bound must not dispatch.

| Check | PASS | FAIL | ABSTAIN |
|---|---|---|---|
| `branch.table_targets` (claim: the target set) | Every index was run and the candidate lists every destination they compute. | An admitted index computes a destination the candidate omits. The witness gives the index, the argument value, the table reads and the destination. It is unconditional only for an argument-rooted run over immutable memory. | No bound was found (`NO_INDEX_BOUND`), or the branch is an indirect call, is unreachable over direct edges (computed goto), sits behind a bound that does not bind, or computes non-code. Also when coverage is sampled or partial, or the ISA is unsupported. |

Listed addresses that no index computes are reported in the summary but never
refuted, because another path may reach them. Duplicate table entries are
fine. Bounded execution of one local computation does not establish every way
the program reaches the branch; the receipt's assumptions say so.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/indirect_branch/target_validator
```

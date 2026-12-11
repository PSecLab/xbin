# `boundary_validator` — function boundary verifier

Checks every proposed `function_boundary` candidate against the original code
using **Function Interface Analysis** (`vfia`, x86-64 System V). It runs on
the verification base image (`plugins/_bases/verification`).

From the proposed entry, the original instructions are followed under the
ordinary call contract: `rsp = SP0`, and the slot at `SP0` holds the entry
return address `RA0`, an identity token rather than a guessed number. Each
candidate then gets two receipts:

| Check | Scope / property | PASS | FAIL | ABSTAIN |
|---|---|---|---|---|
| `boundary.entry` | subclaim: *ordinary-call entry* | A `ret` returns through `RA0` with `rsp = SP0+8` and rbx, rbp, r12-r15 restored. A tail transfer that hands on the intact frame also passes. | Every return goes through another slot. The witness is a unicorn replay with distinct sentinel return addresses, plus the owning function when this is one of its fragments. **Conditional**: an interface conflict under the ordinary entry contract, not proof that a custom convention is impossible. | The origin is unknown after an escaped frame address, the bad return lies only behind an unresolved call, the analysis was truncated, or the ISA is unsupported. |
| `boundary.extent` | claim: `end` (checked only from an entry that passed) | `end` closes the contiguous code this invocation owns, with trailing fill allowed, and every path was followed. | An owned instruction straddles `end`, or the owned body continues past it (first excluded instruction, incoming edge, frame and the RA0 return it reaches). Also fails when `[.., end)` swallows another entry that returns normally and is never reached. | Bytes before `end` are unreached (dead code or unresolved paths do not prove a large end), or the analysis is incomplete. |

Owned code outside the contiguous body (GCC `.cold` fragments) is listed in
`coverage.fragments` together with a representation-limit note. It never moves
`end`: one interval cannot hold it.

Call continuations are owned only once a later normal return proves the frame
continued. A call whose continuation is another proposed entry, a likely
noreturn call, stops ownership. Limits: 2,000 instructions and 1,024 states per
entry (best_effort) and 20,000 / 4,096 (extended). Preflight only checks that
the entry decodes.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/function_boundary/boundary_validator
```

The tests distinguish two plausible ends with a frame/return-origin witness.
They cover the mid-epilogue `pop rbx; ret` entry, the cold fragment and its
owner, a leaf, a tail transfer, an entry without a prologue, and an unknown
stack alias that keeps the uncertainty. They also check a too-large end over a
foreign entry versus over padding, every candidate contradicted, and an
unsupported ISA.

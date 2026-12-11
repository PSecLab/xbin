# `cfg_validator` — control-flow graph verifier

Runs on the verification base image (`plugins/_bases/verification`).

Control-flow-graph verifier: the transfers the original instructions make.

For each candidate graph it decodes every block reachable from the entry, from
the block's address to its terminator (stopping where another claimed block
begins), and derives the transfers the machine code requires:

* a direct ``jmp X`` requires the edge to ``X``; a conditional jump requires
  both its target and its fall-through; straight-line code running into the
  next claimed block requires that edge;
* a ``call`` continues to the next instruction only when the callee is shown
  to return normally (``vfia``: a return through RA0); an unknown callee
  makes that continuation undecided, never required;
* ``ret``, traps and indirect jumps require nothing here (indirect targets
  are ``indirect_branch``'s question).

``cfg.direct_transfers`` (claim: the control flow)
    FAIL when a required transfer is absent: the source block and its target
    map unambiguously and the edge is missing (projection NO). The witness
    is the decoded instruction; for a ``cmp reg, imm; jcc`` pair a local
    experiment (the comparison run with ``imm`` and ``imm+1``, forced at the
    compare, so conditional) shows both successors.
    PASS when every required transfer of every reachable claimed block is
    represented and none was undecided.
    ABSTAIN when a target falls inside another claimed block (a split the
    candidate did not make: representation ambiguous), when bytes do not
    decode, or for an unsupported ISA.

Extra edges are never refuted: an unobserved edge is not a false one.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/cfg_generation/cfg_validator
```

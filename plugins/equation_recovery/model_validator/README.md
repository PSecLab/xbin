# `model_validator` — model/program verifier

Runs on the verification base image (`plugins/_bases/verification`).

Equation/model verifier: runs submitted executable programs unchanged and
chooses the experiments an original replay must decide.

What is checked, per candidate (``model``, each ``program`` and the
producer's ``validation`` stay distinct subjects):

``equation.program_binding`` (payload: one program)
    The program names the binary it was recovered from (its manifest's
    ``target_sha256``) and, when the payload carries ``sha256``, that digest
    is the source's. FAIL when either differs: the program is about other
    bytes, or not the program the producer described.
``equation.program_runs`` (payload: one program)
    The exact submitted source is loaded in its own installed runtime (BIND's
    Julia, unchanged: no parsing, rewriting or re-export) and its entry is
    invoked on the selected cases through the export's documented recipe
    (``piecewise_scalar``: ``evaluate(x...)`` in the model's input order).
    PASS records the outputs (raw float32 bits). ABSTAIN:
    ``CANDIDATE_RUNTIME_UNAVAILABLE`` (no runtime configured, or Modelica),
    ``EXPORT_INVOCATION_UNAVAILABLE`` (the interface has no documented
    recipe here: state graphs need a register/memory baseline),
    ``EXPORT_INVOCATION_FAILED`` (the launcher or runtime failed -- which
    side failed is recorded; a launcher error is never a behavioural FAIL).
``equation.original_replay`` (claim)
    The semantic check: the original function executed on the selected cases
    and compared with each program under its fidelity contract. BIND
    declares the seam (``bind.execution.FunctionExecutor``: capture /
    restore / execute) but ships no implementation, and the xBIN adapter
    exposes no replay; no endpoint is invented. ABSTAIN
    ``ORIGINAL_REPLAY_UNAVAILABLE``, with the cases chosen for it attached:
    seed cases from the model's domain (endpoints, zero, sign changes, guard
    bounds, seeded stratified draws; at most 64) ranked by the disagreement
    between candidates' own outputs, best 8 plus a quarter reserved for
    boundaries independent of disagreement. Producer validation is
    reported as producer-reported, never as independent evidence.

The Julia runtime is the operator's BIND install: set `BIND_DEPS` on the orchestrator (mounted
read-only; `bind-venv/julia_env/pyjuliapkg/meta.json` names the executable) or `XBIN_JULIA`.
Without it, program checks ABSTAIN `CANDIDATE_RUNTIME_UNAVAILABLE`.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/equation_recovery/model_validator
```

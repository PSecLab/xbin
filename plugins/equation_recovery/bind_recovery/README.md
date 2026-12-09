# bind_recovery — BIND numerical recovery

Posts **validated mathematical models** of firmware functions to
`equation_recovery`, produced by BIND (bottom-up binary numerical recovery).

BIND executes the original function under FastDyn/QEMU, fits each control path's
numerics with PySR, derives the path guards from the binary itself, and admits a
model only after it matches fresh executions (final split held out) inside a
declared domain. This plugin drives an existing BIND install headless, through
the same session API its dashboard's **Recover all** button uses, and converts
every admitted model into xbin's standard format.

## What it posts

One result per recovered function, keyed by its entry address (`0x80000be`):

| field | content |
|---|---|
| `model` | **the claim.** `{kind, inputs, outputs, ...}`: typed signals with their ABI locations (`register:d0+4`), and per kind the structure: `piecewise` → `pieces[{guard, expression, component, path_signature}]` where `guard` holds the binary-derived predicate, input bounds and control state; `guarded_function` → `domain`, `paths`; `state_transition` → the connected control graph. Host paths are stripped so the claim is portable. |
| `programs` | **Julia, `exact`:** BIND's standalone export (`BINDProgram.evaluate`; float32 and ARM register/memory semantics; no Python, PySR or ELF needed to run it), with its manifest. **Modelica, `approximate`:** the engineering view, generated from the model (`modelica_export.py`): a package holding the function and every function it calls, with guards as `if/elseif`, recursion and calls intact, pointer writes as output words, and the validated domain on each input. `Real` is float64, so it is an approximation of the float32 binary, valid inside that domain. |
| `validation` | BIND's verdict and per-split validation reports (counts, max abs/ULP error). |
| `recovered_expression` | the model rendered as math, e.g. `y0 = (x1 * (1.0 - x2)) + (x2 * x0)`, with dependency components inlined. |

Two producers that recover the same model merge into one hypothesis; the
program, validation and wording are evidence and never split them.

## Modelica coverage

Generated for `piecewise` and `guarded_function` models. A `state_transition`
model (e.g. a controller's step function) is the binary's own control flow with
learned numerical stages swapped in; it has no equation-level form, so it gets
no Modelica and `validation.modelica` says why, rather than an invented one.

On the PID demo, 10 of 11 functions get Modelica. Run against BIND's exact
Julia on 25 random in-domain inputs each, every one agrees to float32
rounding (max relative difference 1.6e-7), and `reset_state`'s memory writes
match byte for byte.

## Setup

BIND is an operator install, not baked into the image: its virtualenv, FastDyn
build and Julia depot record absolute paths, so each tree is bind-mounted at its
own path (`[[host_mounts]]` in `xbin-plugin.toml`). Set on the orchestrator:

```bash
export BIND_ROOT=/data/bind              # the BIND checkout (profiles, saved models)
export BIND_DEPS=/data/bind-deps         # bind-venv/, FastDyn/ (built, with its QEMU), PySR/
export BIND_JULIA_DEPOT=$HOME/.julia     # the depot PySR's Julia packages were precompiled into
xbin-orchestrator
```

Unset, the plugin starts, logs which variables are missing, and posts nothing.
BIND writes lock files and exports into its own artifact tree, as it does when
run directly, so `BIND_ROOT` and `BIND_DEPS` are mounted writable.

Optional (forwarded when set): `BIND_MODE=saved` publishes the models already
saved in the binary's profile without new fits (seconds instead of an hour);
`BIND_TIMEOUT` (seconds, default 5400); `BIND_WORKERS` (default: half the CPUs).

## Which binaries

BIND needs an execution recipe for a binary: a target-bound profile
`<binary>.bind.json` whose `target_sha256` is the binary's sha256 (xbin's
`binary_id`). The plugin looks for one beside the upload and under `BIND_ROOT`
(`*/`, `*/*/`, `artifacts/*/*/`). No profile, no run: it says so and skips.
BIND targets ARM Thumb hard-float ELF with DWARF.

## Notes

* The Julia depot is passed as `JULIA_DEPOT_PATH=<depot>:`. The trailing
  separator keeps Julia's bundled stdlib depot on the path; without it every
  precompiled package is rebuilt, and BIND's parallel fits race on it.
* Functions BIND covers only as part of a connected model, or fails to recover,
  are not posted; its dashboard (in the session log) explains each.

Test the conversion without BIND: `pytest plugins/equation_recovery/bind_recovery`
(the OpenModelica test runs when `omc` is installed).

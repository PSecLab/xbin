# `angr_cfg` — angr CFG generation

Runs angr's CFGFast over the uploaded target and posts each function's
control-flow graph to `cfg_generation`, keyed by its entry address. angr loads
position-independent binaries at `0x400000`; the plugin translates back to
link-time addresses, as the [standard](../../../docs/result_formats.md) requires,
and skips the stubs angr creates for imported functions.

- **Base image:** `python:3.11-slim` (self-contained; the orchestrator builds it)
- **Weight:** `0.90`
- **Competes with:** [`../radare/`](../radare/README.md): both post per-function
  graphs at the same addresses. Where they see the same control flow they share
  one hypothesis, even though angr ends a block at every call and radare2 does not.

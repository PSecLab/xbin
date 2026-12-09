# `radare_cfg` — radare2 CFG generation

Analyzes the uploaded target with radare2 (r2pipe) and posts each function's
control-flow graph (`agfj`) to `cfg_generation`, keyed by its entry address.
The binary is opened with its headers parsed, so addresses are link-time
virtual addresses as the [standard](../../../docs/result_formats.md) requires
(`-n` would give file offsets).

- **Base image:** `python:3.11-slim` (self-contained; the orchestrator builds it)
- **Weight:** `0.85`
- **Competes with:** [`../angr/`](../angr/README.md)

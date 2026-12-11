# `angr_boundaries` — angr function boundary discovery

Discovers function start/end addresses with angr and posts them to
`function_boundary`. angr loads position-independent binaries at `0x400000`; the
plugin translates back to link-time addresses, as the
[standard](../../../docs/result_formats.md) requires, and skips the stubs angr
creates for imported functions.

- **Base image:** `xbin-angr:latest` (built by `plugins/_bases/angr/build.sh`)
- **Weight:** `0.90`
- **Competes with:** [`../radare/`](../radare/README.md) and
  [`../binja/`](../binja/README.md); judged by
  [`../boundary_ranker/`](../boundary_ranker/README.md) and checked by
  [`../boundary_validator/`](../boundary_validator/README.md).

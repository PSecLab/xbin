# `flirt_matcher` — IDA FLIRT signature matching

Names functions by matching IDA FLIRT signature libraries and posts the names to
`symbol_matching` in the [standard format](../../../docs/result_formats.md):
keyed by the function's address, `{"known_function", "library"}`.

FLIRT signatures describe the first bytes of known functions, so they are matched
at function starts, and this plugin does not find functions itself. It matches at
the starts other plugins post to **`function_boundary`**: those already known when a
binary arrives (read through the standard per-function view, `xbin.functions()`)
and those posted afterwards. **Run it alongside a
`function_boundary` plugin**, or it has nothing to match.

Addresses are mapped to file bytes through the ELF program headers or the PE
section table (raw images are read as loaded at 0). When several signatures
match one function, each name is posted as its own hypothesis, with confidence
split between them.

- **Base image:** `python:3.11-slim` (self-contained). The image bundles the
  signatures from `maktm/flirtdb`, which are mostly MSVC runtime libraries.
  Point `XBIN_FLIRT_SIG_DIR` at your own `.sig` files for other toolchains.
- **Weight:** `0.95`

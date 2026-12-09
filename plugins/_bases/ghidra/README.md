# `xbin-ghidra:latest` -- shared base image

Base-image bundle, not a plugin: the build file is `Dockerfile.base`, so plugin
discovery (which keys on the exact name `Dockerfile`) skips this directory.

Carries Ghidra 12.2 (headless) driven from Python through the PyGhidra it ships, on a JDK 25, the xbin SDK's transport dependencies (grpcio, protobuf, redis),
and `ghidra_helpers.py` on `PYTHONPATH`, so each plugin built on it is a worker and a
four-line Dockerfile.

```bash
plugins/_bases/ghidra/build.sh      # -> xbin-ghidra:latest   (make bases builds every bundle)
```

Build it before starting the plugins that use it: function_prototype/ghidra, call_graph/ghidra, decompilation/ghidra, indirect_branch/ghidra. Without it their image
build fails, the orchestrator records why, and the plan carries on without them.

## Known issues

- **A declared signature's origin is unknown.** Ghidra applies signatures both
  from the binary's DWARF and from its own signature archives, which match by
  name alone (a CRT `_init` gets an unrelated library's prototype), and records
  both the same way. The prototype plugin therefore posts either as
  `source: library` at the decompiler's confidence, never as `debug_info`;
  DWARF ground truth comes from `function_prototype/dwarf`.
- **Variadic functions in stripped binaries.** Without a declared signature the
  decompiler counts the varargs register-save area as parameters (`logf_(fmt,
  ...)` became 15 parameters on x86-64), so its prototype of a stripped variadic
  function is usually wrong. Corroboration cannot fix it when every tool
  disagrees.

`ghidra_helpers.program(path)` imports a binary into a throwaway project, auto-analyses it and yields a `Program` with link-time address translation (Ghidra loads a position-independent ELF at 0x100000), the decompiler, and `function_at` for refinement.

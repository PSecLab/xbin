# `xbin-lief:latest` -- shared base image

Base-image bundle, not a plugin: the build file is `Dockerfile.base`, so plugin
discovery (which keys on the exact name `Dockerfile`) skips this directory.

Carries LIEF 0.17 (ELF, PE and Mach-O parsing) and pyelftools (DWARF), the xbin SDK's transport dependencies (grpcio, protobuf, redis),
and `lief_helpers.py` on `PYTHONPATH`, so each plugin built on it is a worker and a
four-line Dockerfile.

```bash
plugins/_bases/lief/build.sh      # -> xbin-lief:latest   (make bases builds every bundle)
```

Build it before starting the plugins that use it: strings/lief, imports/lief, exports/lief, binary_properties/lief, function_prototype/dwarf. Without it their image
build fails, the orchestrator records why, and the plan carries on without them.

`lief_helpers.Parsed(path)` gives imports (with library and version), defined globals, data sections and string literals at link-time addresses (PE RVAs become ImageBase + RVA).

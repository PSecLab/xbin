# `xbin-radare:latest` -- shared base image

Base-image bundle, not a plugin: the build file is `Dockerfile.base`, so plugin
discovery (which keys on the exact name `Dockerfile`) skips this directory.

Carries radare2 5.9.0 and r2pipe, the xbin SDK's transport dependencies (grpcio, protobuf, redis),
and `radare_helpers.py` on `PYTHONPATH`, so each plugin built on it is a worker and a
four-line Dockerfile.

```bash
plugins/_bases/radare/build.sh      # -> xbin-radare:latest   (make bases builds every bundle)
```

Build it before starting the plugins that use it: function_prototype/radare, call_graph/radare, indirect_branch/radare, strings/radare, imports/radare, exports/radare, binary_properties/radare. Without it their image
build fails, the orchestrator records why, and the plan carries on without them.

`radare_helpers.session(path, analysis)` opens an analysed r2pipe session; radare2 loads at link-time addresses, so no translation is needed. `function_at` defines a function at an address for refinement. (The older function_boundary and cfg_generation radare2 plugins are self-contained and do not use this base.)

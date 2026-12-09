# `xbin-angr:latest` -- shared base image

Base-image bundle, not a plugin: the build file is `Dockerfile.base`, so plugin
discovery (which keys on the exact name `Dockerfile`) skips this directory.

Carries angr 9.2.213, its dependency tree pinned in constraints.txt (newer bitstring and pycparser releases break it), the xbin SDK's transport dependencies (grpcio, protobuf, redis),
and `angr_helpers.py` on `PYTHONPATH`, so each plugin built on it is a worker and a
four-line Dockerfile.

```bash
plugins/_bases/angr/build.sh      # -> xbin-angr:latest   (make bases builds every bundle)
```

Build it before starting the plugins that use it: function_prototype/angr, call_graph/angr, decompilation/angr, indirect_branch/angr. Without it their image
build fails, the orchestrator records why, and the plan carries on without them.

`angr_helpers.Loaded(path)` builds the project and its fast CFG and translates addresses back to link-time (angr rebases position-independent code, often to 0x400000) with Thumb bit 0 cleared. (The older function_boundary and cfg_generation angr plugins are self-contained and do not use this base.)

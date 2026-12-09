# Ghidra Indirect Branches

Category: [`indirect_branch`](../../../docs/result_formats.md) · plugin name: `ghidra_branches` · weight 0.90

Reports the targets Ghidra resolved for indirect jumps and calls (switch tables included).

Targets are the flow references Ghidra's switch analysis attached to each computed jump or call.

Base image: `xbin-ghidra:latest`, built by [`plugins/_bases/ghidra/build.sh`](../../_bases/ghidra/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-indirect_branch-ghidra_branches <build context with the SDK staged>
docker run --rm --network host xbin-plugin-indirect_branch-ghidra_branches
```

The orchestrator does both when it plans an upload that needs `indirect_branch`.

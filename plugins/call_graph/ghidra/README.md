# Ghidra Call Graph

Category: [`call_graph`](../../../docs/result_formats.md) · plugin name: `ghidra_callgraph` · weight 0.90

Lists each function's direct callees from Ghidra's analysed instruction flows.

Every call instruction with a fixed target counts; calls through a register or memory count as `indirect_calls`. Implements `on_refine`.

Base image: `xbin-ghidra:latest`, built by [`plugins/_bases/ghidra/build.sh`](../../_bases/ghidra/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-call_graph-ghidra_callgraph <build context with the SDK staged>
docker run --rm --network host xbin-plugin-call_graph-ghidra_callgraph
```

The orchestrator does both when it plans an upload that needs `call_graph`.

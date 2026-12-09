# angr Call Graph

Category: [`call_graph`](../../../docs/result_formats.md) · plugin name: `angr_callgraph` · weight 0.85

Lists each function's direct callees from angr's fast CFG call sites.

A call site whose target angr cannot resolve to code in this binary counts as an indirect call.

Base image: `xbin-angr:latest`, built by [`plugins/_bases/angr/build.sh`](../../_bases/angr/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-call_graph-angr_callgraph <build context with the SDK staged>
docker run --rm --network host xbin-plugin-call_graph-angr_callgraph
```

The orchestrator does both when it plans an upload that needs `call_graph`.

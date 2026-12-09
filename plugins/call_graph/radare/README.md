# radare2 Call Graph

Category: [`call_graph`](../../../docs/result_formats.md) · plugin name: `radare_callgraph` · weight 0.80

Lists each function's direct callees from radare2's cross-references (`axffj`).

Only references to executable sections count as callees: a call through the GOT is an indirect call. Implements `on_refine`.

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-call_graph-radare_callgraph <build context with the SDK staged>
docker run --rm --network host xbin-plugin-call_graph-radare_callgraph
```

The orchestrator does both when it plans an upload that needs `call_graph`.

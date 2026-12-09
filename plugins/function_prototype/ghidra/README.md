# Ghidra Prototypes

Category: [`function_prototype`](../../../docs/result_formats.md) · plugin name: `ghidra_prototype` · weight 0.90

Recovers each function's prototype with Ghidra's decompiler (parameter IDs, storage, return type).

Uses the decompiler's view of each function, so a binary without debug information still gets typed parameters. Where Ghidra applied debug information or a library signature, `source` says so and the confidence is higher.

Base image: `xbin-ghidra:latest`, built by [`plugins/_bases/ghidra/build.sh`](../../_bases/ghidra/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-function_prototype-ghidra_prototype <build context with the SDK staged>
docker run --rm --network host xbin-plugin-function_prototype-ghidra_prototype
```

The orchestrator does both when it plans an upload that needs `function_prototype`.

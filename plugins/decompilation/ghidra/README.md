# Ghidra Decompiler

Category: [`decompilation`](../../../docs/result_formats.md) · plugin name: `ghidra_decompiler` · weight 0.90

Decompiles every function to C with Ghidra's decompiler.

Decompilations are not compared (each tool's text is an alternative rendering), so this plugin's output stands beside the others.

Base image: `xbin-ghidra:latest`, built by [`plugins/_bases/ghidra/build.sh`](../../_bases/ghidra/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-decompilation-ghidra_decompiler <build context with the SDK staged>
docker run --rm --network host xbin-plugin-decompilation-ghidra_decompiler
```

The orchestrator does both when it plans an upload that needs `decompilation`.

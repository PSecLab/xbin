# angr Decompiler

Category: [`decompilation`](../../../docs/result_formats.md) · plugin name: `angr_decompiler` · weight 0.75

Decompiles every function to C with angr's decompiler.

Functions larger than `XBIN_ANGR_DECOMPILE_MAX_BLOCKS` basic blocks (default 400) are skipped to bound the run time.

Base image: `xbin-angr:latest`, built by [`plugins/_bases/angr/build.sh`](../../_bases/angr/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-decompilation-angr_decompiler <build context with the SDK staged>
docker run --rm --network host xbin-plugin-decompilation-angr_decompiler
```

The orchestrator does both when it plans an upload that needs `decompilation`.

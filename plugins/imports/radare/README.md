# radare2 Imports

Category: [`imports`](../../../docs/result_formats.md) · plugin name: `radare_imports` · weight 0.90

Lists the binary's imported symbols as radare2 reports them (`iij`).

The slot is the import's PLT stub where radare2 gives one.

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-imports-radare_imports <build context with the SDK staged>
docker run --rm --network host xbin-plugin-imports-radare_imports
```

The orchestrator does both when it plans an upload that needs `imports`.

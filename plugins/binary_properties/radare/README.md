# radare2 Properties

Category: [`binary_properties`](../../../docs/result_formats.md) · plugin name: `radare_properties` · weight 0.85

Reports the binary's properties as radare2's `iIj` and `iej` give them.

entry, NX, PIE, canary, RELRO, stripped, static, compiler, language and OS.

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-binary_properties-radare_properties <build context with the SDK staged>
docker run --rm --network host xbin-plugin-binary_properties-radare_properties
```

The orchestrator does both when it plans an upload that needs `binary_properties`.

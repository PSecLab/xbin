# LIEF Properties

Category: [`binary_properties`](../../../docs/result_formats.md) · plugin name: `lief_properties` · weight 0.95

Reports the binary's hardening and build properties: entry, NX, PIE, canary, fortify, RELRO, stripped, static, debug info, compiler.

Read from the format's headers, dynamic section and symbols (no execution).

Base image: `xbin-lief:latest`, built by [`plugins/_bases/lief/build.sh`](../../_bases/lief/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-binary_properties-lief_properties <build context with the SDK staged>
docker run --rm --network host xbin-plugin-binary_properties-lief_properties
```

The orchestrator does both when it plans an upload that needs `binary_properties`.

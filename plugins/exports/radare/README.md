# radare2 Exports

Category: [`exports`](../../../docs/result_formats.md) · plugin name: `radare_exports` · weight 0.90

Lists the functions and data objects the binary defines for others, as radare2 reports them (`iEj`).

Symbols without a type (section markers such as `_edata`) are left out, as the standard asks.

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-exports-radare_exports <build context with the SDK staged>
docker run --rm --network host xbin-plugin-exports-radare_exports
```

The orchestrator does both when it plans an upload that needs `exports`.

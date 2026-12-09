# LIEF Exports

Category: [`exports`](../../../docs/result_formats.md) · plugin name: `lief_exports` · weight 0.95

Lists the functions and data objects the binary defines for others, with their addresses.

ELF: defined global and weak symbols of both symbol tables; PE: the export directory; Mach-O: exported symbols.

Base image: `xbin-lief:latest`, built by [`plugins/_bases/lief/build.sh`](../../_bases/lief/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-exports-lief_exports <build context with the SDK staged>
docker run --rm --network host xbin-plugin-exports-lief_exports
```

The orchestrator does both when it plans an upload that needs `exports`.

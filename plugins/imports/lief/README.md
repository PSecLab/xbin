# LIEF Imports

Category: [`imports`](../../../docs/result_formats.md) · plugin name: `lief_imports` · weight 0.95

Lists the binary's imported symbols with their library, version and slot (ELF, PE, Mach-O).

For ELF, the library comes from the version requirement each symbol carries (e.g. `GLIBC_2.2.5` -> `libc.so.6`).

Base image: `xbin-lief:latest`, built by [`plugins/_bases/lief/build.sh`](../../_bases/lief/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-imports-lief_imports <build context with the SDK staged>
docker run --rm --network host xbin-plugin-imports-lief_imports
```

The orchestrator does both when it plans an upload that needs `imports`.

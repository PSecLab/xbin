# LIEF Strings

Category: [`strings`](../../../docs/result_formats.md) · plugin name: `lief_strings` · weight 0.90

Finds the string literals in the binary's data sections (ASCII, UTF-8, UTF-16LE).

A literal is a NUL-terminated printable run of at least 4 characters that starts after a NUL, in the constant and initialised data sections.

Base image: `xbin-lief:latest`, built by [`plugins/_bases/lief/build.sh`](../../_bases/lief/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-strings-lief_strings <build context with the SDK staged>
docker run --rm --network host xbin-plugin-strings-lief_strings
```

The orchestrator does both when it plans an upload that needs `strings`.

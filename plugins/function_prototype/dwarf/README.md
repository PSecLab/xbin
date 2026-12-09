# DWARF Prototypes

Category: [`function_prototype`](../../../docs/result_formats.md) · plugin name: `dwarf_prototype` · weight 0.99

Reads each function's declared prototype from the binary's DWARF debug information.

Ground truth when the binary carries DWARF (`-g`): the declared return type, parameters and variadic-ness of every out-of-line function. Posts nothing for a binary without debug information.

Base image: `xbin-lief:latest`, built by [`plugins/_bases/lief/build.sh`](../../_bases/lief/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-function_prototype-dwarf_prototype <build context with the SDK staged>
docker run --rm --network host xbin-plugin-function_prototype-dwarf_prototype
```

The orchestrator does both when it plans an upload that needs `function_prototype`.

# capa Capabilities

Category: [`function_capabilities`](../../../docs/result_formats.md) · plugin name: `capa_capabilities` · weight 0.90

Identifies what each function does (e.g. `encrypt data using RC4`, `create process`) with Mandiant capa's rules.

Runs the standalone capa release (rules embedded) on the binary and posts the function-scope and basic-block-scope rule matches, grouped by function. Static analysis of x86 and x86-64 ELF and PE only.

Self-contained image: the Dockerfile downloads the tool.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-function_capabilities-capa_capabilities <build context with the SDK staged>
docker run --rm --network host xbin-plugin-function_capabilities-capa_capabilities
```

The orchestrator does both when it plans an upload that needs `function_capabilities`.

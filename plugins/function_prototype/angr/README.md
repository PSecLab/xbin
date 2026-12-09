# angr Prototypes

Category: [`function_prototype`](../../../docs/result_formats.md) · plugin name: `angr_prototype` · weight 0.75

Recovers each function's prototype with angr's calling-convention analysis.

Runs angr's `CompleteCallingConventions` over its fast CFG: arguments from register and stack use, including at call sites. It does not see floating-point arguments passed in vector registers on every architecture.

Base image: `xbin-angr:latest`, built by [`plugins/_bases/angr/build.sh`](../../_bases/angr/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-function_prototype-angr_prototype <build context with the SDK staged>
docker run --rm --network host xbin-plugin-function_prototype-angr_prototype
```

The orchestrator does both when it plans an upload that needs `function_prototype`.

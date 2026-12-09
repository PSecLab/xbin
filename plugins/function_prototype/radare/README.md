# radare2 Prototypes

Category: [`function_prototype`](../../../docs/result_formats.md) · plugin name: `radare_prototype` · weight 0.65

Recovers each function's prototype from radare2's `aaa` analysis (argument and type analysis).

Takes `afcfj` after `aaa`: argument analysis plus radare2's type library for known functions. Its argument counts on variadic and floating-point functions are rough; corroboration sorts that out. Implements `on_refine`.

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-function_prototype-radare_prototype <build context with the SDK staged>
docker run --rm --network host xbin-plugin-function_prototype-radare_prototype
```

The orchestrator does both when it plans an upload that needs `function_prototype`.

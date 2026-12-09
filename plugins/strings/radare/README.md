# radare2 Strings

Category: [`strings`](../../../docs/result_formats.md) · plugin name: `radare_strings` · weight 0.85

Reports the strings radare2 finds in the binary's data sections (`izj`).

Each string is decoded from the bytes radare2 points at, not from `izj`'s escaped text.

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-strings-radare_strings <build context with the SDK staged>
docker run --rm --network host xbin-plugin-strings-radare_strings
```

The orchestrator does both when it plans an upload that needs `strings`.

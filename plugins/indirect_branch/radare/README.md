# radare2 Switch Tables

Category: [`indirect_branch`](../../../docs/result_formats.md) · plugin name: `radare_branches` · weight 0.80

Reports the switch tables radare2's analysis recovered.

Keyed by the address of the table's indirect jump (the last instruction of the block radare2 marks with `switch_op`).

Base image: `xbin-radare:latest`, built by [`plugins/_bases/radare/build.sh`](../../_bases/radare/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-indirect_branch-radare_branches <build context with the SDK staged>
docker run --rm --network host xbin-plugin-indirect_branch-radare_branches
```

The orchestrator does both when it plans an upload that needs `indirect_branch`.

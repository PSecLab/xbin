# angr Indirect Branches

Category: [`indirect_branch`](../../../docs/result_formats.md) · plugin name: `angr_branches` · weight 0.85

Reports the targets angr's indirect-jump resolvers (jump tables and others) found.

Keyed by the branch instruction's address; targets outside the binary (an import's extern stub) are left out.

Base image: `xbin-angr:latest`, built by [`plugins/_bases/angr/build.sh`](../../_bases/angr/README.md); run it before starting this plugin.

Run standalone against a running orchestrator:

```bash
docker build -t xbin-plugin-indirect_branch-angr_branches <build context with the SDK staged>
docker run --rm --network host xbin-plugin-indirect_branch-angr_branches
```

The orchestrator does both when it plans an upload that needs `indirect_branch`.

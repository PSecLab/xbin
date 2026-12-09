# Known issues — orchestrator core

Issues in the framework itself: the orchestrator, the SDK, `libxbin`, and the
shared test harness.

Anything specific to an analysis tool lives with that tool — look for a
`KNOWN_ISSUES.md` in the relevant plugin directory, or in the
`plugins/_bases/<image>/` bundle for a whole plugin family:

```bash
find plugins -name KNOWN_ISSUES.md
```

## Verification status

**Fast Docker-free lane** (`make test` / `pytest`): consensus math, REST API,
plugin manifests, and the layering guard. CI-ready — needs only a reachable
Redis.

---

## Fixed

### Category `result_data` fields hardcoded in the core — FIXED

The results-table headline, the `/summary` LLM prompts and the details view
named fields from particular categories' payloads. Plugins now declare this
under `[display.<category>]` (see `docs/sdk_reference.md`), rendered by
`src/xbin_orchestrator/display.py`; the LLM endpoint is configured with the
generic `XBIN_LLM_URL` / `XBIN_LLM_MODEL` (the old names still work).

### Verification stamps read from the wrong place — FIXED

Stamps are stored on the item (`verifications`, keyed by `target_id`), but the
dashboard's vouch counts, `libxbin`'s `Hypothesis.verifications` and the e2e
summary all read them off the hypothesis, so they always showed none. All three
now read the item.

### Concurrent posts to one item lost hypotheses — FIXED

`PostResult`, `SubmitVerification` and `UpdateRank` each read an item's JSON
state from Redis, modify it and write it back, and the gRPC server runs them on
a thread pool. Two workers posting to the same item at once both read the old
state and the second write dropped the first's hypothesis -- in a 24-way test,
16 of 24 posts vanished.

**Fix:** every blackboard write holds a per-item lock (`_item_lock` in
`src/xbin_orchestrator/main.py`) from read through publish. Writes to different
items still run concurrently. Covered by
`tests/test_consensus.py::test_concurrent_posts_to_one_item_are_not_lost`.

### Heartbeats erased worker registration details — FIXED

`Heartbeat` replaced the worker's `xbin:worker_health` record outright, dropping
the `is_validator` / `is_ranker` flags, display name and description that
`RegisterWorker` stored there. It now merges into the existing record.

### Plugin builds silently lost the SDK outside the repo root — FIXED

`_build_plugin_image` looked for `src/`, `pyproject.toml` and `README.md`
relative to the working directory, so an orchestrator launched from anywhere
else built every plugin without the SDK and said nothing. The SDK packages are
now located from where they are imported, and the two root files from the repo
root (`_stage_sdk`). `.xbin_scratch` likewise defaults to the repo root.

### `uploads/` not writable by worker containers — FIXED

`uploads/` is bind-mounted into every worker, but the host dir was created with
the orchestrator's ownership and mode 755, while containers run as their own
uid. Workers that cache sidecar files next to the uploaded binary (analysis
databases, precomputed offsets — a common pattern) could not write them, and
crashed per-item on `open(sidecar, "w")`.

**Fix:** the orchestrator makes every directory it bind-mounts into a worker
world-writable on creation (`_make_world_writable` in
`src/xbin_orchestrator/main.py`). This covers `UPLOAD_DIR` and every
manifest-declared `[[mounts]]` cache dir.

---

## Open

None currently tracked against the core.

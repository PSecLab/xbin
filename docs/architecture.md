# xbin architecture

Developer-facing notes on how the framework is wired: the blackboard, the
consensus math, and the non-obvious parts of the plugin/Docker system. For the
introduction see [`README.md`](../README.md); for writing a plugin see
[`sdk_reference.md`](sdk_reference.md) and [`grpc_schemas.md`](grpc_schemas.md);
for the test lanes see [`e2e_testing.md`](e2e_testing.md).

Nothing here is specific to any analysis tool. Each plugin documents itself in
its own directory — start at [`plugins/AGENTS.md`](../plugins/AGENTS.md) for the
authoring contract, or a plugin's own `README.md` for what it does.

## What this is

**xbin** is a blackboard-architecture orchestrator for binary analysis.
Specialized workers run as Docker containers and post competing *hypotheses*
about a binary to a central blackboard; the orchestrator computes weighted
consensus and broadcasts updates, and workers react.

Plugins are grouped on disk by the *question they answer* rather than by the
tool that answers it, so tools in the same category compete directly — two CFG
generators post to `cfg_generation`, two signature matchers to
`signature_matching`, and the blackboard scores them against each other.

## Commands

```bash
pip install -e .                      # editable install
xbin-orchestrator                     # start engine: gRPC :50051, REST+dashboard :8000, auto-opens browser
xbin-orchestrator --no-browser        # for headless / CI
xbin-orchestrator --plugin-dir PATH   # load out-of-tree plugin collections (repeatable)
xbin-orchestrator --plugin PATH[:category]  # load a single external plugin dir/file (repeatable)

make bases                            # build every plugins/_bases/*/ base image
make stage                            # run every plugin's stage.sh (fixtures -> uploads/)
make tiers                            # list the e2e tiers the installed plugins define

pytest                                # fast Docker-free lane
pytest tests/test_blackboard.py::test_analyzer_submission -v   # single test
pytest -m e2e                         # full stack (opt-in)

docker compose up                     # full stack (redis + orchestrator) in containers
```

**Tests require a reachable Redis on `localhost:6379`.** `tests/conftest.py`
launches a real orchestrator subprocess (`python -m xbin_orchestrator.main`) and
flushes the DB before each test; the orchestrator's `ensure_redis()` will
`docker run` a container named `xbin-redis` if none is up. Tests exercise the
live gRPC + Redis path, not mocks.

**Regenerating gRPC stubs:** `orchestrator_pb2.py` / `orchestrator_pb2_grpc.py`
are generated (marked `DO NOT EDIT`) and checked in. After editing
`src/xbin_orchestrator/orchestrator.proto`, regenerate with grpcio-tools (a
declared build dep):

```bash
python -m grpc_tools.protoc -I src/xbin_orchestrator \
  --python_out=src/xbin_orchestrator --grpc_python_out=src/xbin_orchestrator \
  src/xbin_orchestrator/orchestrator.proto
```

## Architecture

Three importable packages live under `src/` (all installed by the one
`xbin-orchestrator` distribution):

- **`xbin_orchestrator`** — the central engine. `main.py` is the whole backend: FastAPI REST API + gRPC blackboard servicer + Docker container management, plus the entire web dashboard as one embedded HTML string in the `dashboard()` route. Entry point `xbin-orchestrator` → `xbin_orchestrator.main:main`. `plugin_manifest.py` reads the per-plugin `xbin-plugin.toml`.
- **`xbin`** — the SDK plugins import (`import xbin`). `sdk.py` defines the `Worker` class and the module-level helpers. Deliberately just two modules: the orchestrator injects all of `src/` into *every* plugin build context, so anything added here ships inside every plugin image.
- **`libxbin`** — the Python client library external scripts use to drive the orchestrator and read results.

**Redis is the blackboard** — both persistent state and the pub/sub event bus.
Key conventions:

- `xbin:bb:{category}:{item_key}` → hypothesis state: `{"status", "hypotheses": [...]}`, `hypotheses` sorted by `score` descending (index 0 is the current "truth").
- `xbin:bb_logs:{category}` → audit trail; `xbin:syslogs` → system log.
- `xbin:events` → pub/sub channel: `NEW_BINARY` (an upload, announced), `RUN` (work dispatched to one worker, by `target` = `category/name`), `BLACKBOARD_UPDATE`, and `PLAN_COMPLETE`. This is the only thing workers subscribe to.
- `xbin:plan:{binary_id}` → a binary's analysis plan (`xbin:plans` lists them); see [Planning](#planning-and-refinement).
- `xbin:active_workers`, `xbin:worker_health`, `xbin:plugin_state:{category}:{name}` → fleet/liveness/plugin-state tracking.

**The Triad (plugin roles)** — a plugin is a class decorated with
`@xbin.plugin(...)` that implements callbacks and ends with
`xbin.start_worker()`:

- **Analyzer/Producer**: implements `on_new_binary(binary_path, requested_goals)` → `xbin.post_result(item_key, data, confidence)`. Optionally `on_refine(binary_path, items)`: re-examine the items the orchestrator asks about (see below).
- **Verifier** (`is_validator=True`): implements `on_update(category, item_key, new_hypothesis, top_hypothesis)` → `xbin.submit_verification(target_id, verdict, confidence=..., evidence=...)` to attach an immutable verification stamp (`PASS`, `FAIL`, `ABSTAIN`). Verifiers never modify hypothesis scores.
- **Ranker** (`is_ranker=True`): implements `on_update(...)` → `xbin.update_rank(item_key, target_id, new_score)` to absolutely override a hypothesis score. Rankers are the only components allowed to calculate scores or ordering.

The decorator also takes `display_name=` and `description=` (shown on the
dashboard cards; discovered statically via regex before the plugin starts).
`post_result(item_key, data, confidence, category=...)` accepts an optional
`category` override so one worker can post to a different blackboard than its
own — a tool that answers two questions at once contributes to both without
registering twice.

**Consensus math & verification stamps** live in
`XbinOrchestratorServicer.PostResult` / `SubmitVerification` / `UpdateRank` in `main.py`:

- Known categories have a [standard result format](result_formats.md), checked on every post: the item key is the function's address (canonicalized, so spellings of one address meet on one item) and `data` carries a *claim*. A result that breaks it is rejected (`XBIN_SCHEMA_MODE=warn`: accepted and flagged).
- Each upload is identified by the sha256 of its bytes (`xbin:binaries`, `xbin:current_binary`). The SDK sends the id of the binary its worker is handling with every result, and the item records it as `binary_id`; a result about a different binary supersedes the item. `GET /api/v1/functions` serves one binary's results as a per-function view in standard fields only ([Reading results](result_formats.md#reading-results)).
- A hypothesis `id` is `sha256(sorted-json of its claim)[:12]` → backends making the same claim, whatever their evidence, share one hypothesis as its `producers`. In a category with no standard the whole `data` is the claim. Each producer contributes `confidence * weight`, where the weight is the backend's declared `weight` (see the manifest below; unknown backends fall back to `0.5`), kept per producer in `support`. **Agreement is evidence:** the score is `1 - prod(1 - s)` over `support`, so one producer keeps its own score and each further tool making the same claim raises it, never past 1. A producer whose payload differs (its own evidence for the same claim) is kept as a payload variant. A score a ranker has set (`ranked`) is not rescored by later agreement.
- **Verifiers**: submit immutable stamps containing `target_id`, `verifier_name`, `verifier_version`, `verdict` (`PASS`/`FAIL`/`ABSTAIN`), optional `confidence`, `evidence`, and `timestamp`. Stamps are stored under `verifications` separately from `hypotheses` and never mutate hypothesis scores or ordering. Verification targets must be explicit immutable IDs (the `"TOP"` alias is rejected). A stamp is bound to the binary, analysis context and payload it checked and carries a versioned receipt; stale, duplicate and identity-free stamps are handled as described in [Verification](verification.md).
- Each distinct producer payload under a claim is kept (`payloads`, `producer_payload`, `selected_payload`); `base_score` keeps the producers' own score next to any ranked `score`; every content change increments the item's `revision`.
- Status is `CONFLICTED` when the top two hypotheses make different claims and their score gap is `<= MARGIN_THRESHOLD` (0.05); otherwise `RESOLVED`. In a category that is not compared (renderings, e.g. decompilations) it is always `RESOLVED`: each result is an alternative.
- **Rankers**: are the only components allowed to override hypothesis scores or ordering, via `update_rank`.

## Planning and refinement

An upload is not broadcast for workers to pick over; the orchestrator plans it
and drives it to completion (`planner.py`, wired in `main.py`). Nothing in it
names a tool: plugins declare what they build on (`consumes`) and what they can
analyse (`[accepts]`) in their manifest.

1. **Identify.** The binary's container format and architecture are read from
   its header (`binfmt.py`) and stored on the binary record.
2. **Plan.** The requested categories -- **every category an installed plugin
   produces when none are requested** -- plus, transitively, the categories
   their producers consume. Each producer of those categories that accepts the
   binary is a step; the others are recorded as `skipped` with the reason.
   Verifiers and rankers of the planned categories are `reactive` steps.
3. **Start.** Plugins the plan needs that are not running are started
   (`XBIN_AUTOSPAWN=0`: only running ones take part; the rest are skipped as
   not running).
4. **Dispatch.** A producer is sent a `RUN` (`mode: analyze`) once its worker
   is registered and every producer of each category it consumes has finished,
   so it builds on their final consensus. The SDK reports `running`, then
   `done` or `failed` (`ReportWork`). A worker that registers later -- started
   by hand, or restarted mid-run -- is given its part then: catch-up needs no
   replay, because the SDK subscribes before it registers. A verifier or ranker
   that joins late gets `mode: review` and sees the board as if each result had
   just been posted.
5. **Verify.** When every producer has finished a round, each live verifier
   drains its checks for the binary (`mode: verify`) within its budget and
   reports `complete`, `partial`, `unavailable` or `failed`
   ([Verification](verification.md#the-verify-phase)).
6. **Refine.** Then the board is examined for
   items that are `conflicted`, `failed_verification` (the leading claim has a
   usable contradiction, whatever else passed), or `uncorroborated` (one tool's claim although other
   tools of the category ran). Each producer of the category gets one batch
   (`mode: refine`, `on_refine(binary_path, items)`) -- uncorroborated items
   only to the tools that did not make the claim. A re-examination that
   agrees corroborates the claim; one that disagrees makes a dispute visible.
   A tool without `on_refine` says so and is not asked again; nothing is asked
   twice; at most `XBIN_REFINE_ROUNDS` (2) rounds of at most
   `XBIN_REFINE_MAX_ITEMS` (1000) items per tool. Categories that are not
   compared (renderings such as decompilations, see
   [Result formats](result_formats.md)) are never refined: there is nothing
   for another tool to confirm.
7. **Complete.** `phase: complete` and a `PLAN_COMPLETE` event. A planned
   plugin that never registers or never acknowledges its dispatch
   (`XBIN_START_TIMEOUT`, 3600 s), or a worker that goes silent mid-run
   (`XBIN_WORKER_TIMEOUT`, 60 s), is marked failed so the plan can finish.

`GET /api/v1/plan[?binary_id=]` serves the plan: why each category is in it,
each step's state and reason, and the refinement round; libxbin's
`client.plan()` / `client.wait_for_plan()` / `job.wait()` read it, and the
dashboard shows it under *Start Analysis*.

## Plugin system & Docker (the non-obvious part)

The orchestrator **builds and runs each plugin as its own Docker container** —
it shells out to the `docker` CLI, so the daemon must be reachable
(docker-compose mounts the socket).

- **Discovery**: walks `PLUGIN_DIRS` (default `plugins/`) for any directory containing a file named exactly `Dockerfile`. Category/name default to the parent-dir / dir names, but are overridden by a `@xbin.plugin(name=..., category=..., display_name=..., description=...)` regex scan of the source, and then by the `xbin-plugin.toml` manifest — most explicit wins. Plugins are grouped on disk as `plugins/<category>/<tool>/`.
- **The manifest** (`xbin-plugin.toml`, optional): how a plugin declares what the core would otherwise hardcode about it — its consensus `weight`, the caches it wants bind-mounted (`[[mounts]]`), operator-provided host trees (`[[host_mounts]]`, mounted only when the operator sets the named variable) and variables to forward (`env_passthrough`), its `shm_size`, which e2e `tiers` it belongs to, and how its results read (`[display.<category>]`, rendered by `src/xbin_orchestrator/display.py`). Read by `src/xbin_orchestrator/plugin_manifest.py`. See [`sdk_reference.md`](sdk_reference.md) for the full field list.
- **SDK injection at build time**: `_build_plugin_image` copies the plugin dir into a temp context and injects `src/` (the SDK), `pyproject.toml`, and `README.md`. That's why plugin Dockerfiles can `COPY src /opt/xbin_sdk` — those files aren't in the plugin dir on disk. (`pyproject.toml` declares `readme = "README.md"`, which is why the README rides along.) A plugin can put the SDK on `PYTHONPATH` rather than `pip install .` to avoid pulling the orchestrator's server deps into a worker.
- **Container runtime**: started with `--network host`, `uploads/` mounted to `/app/uploads`, any manifest-declared cache mounts, and env `XBIN_ORCHESTRATOR=localhost:50051`, `REDIS_HOST=localhost`, plus the LLM gateway's `XBIN_LLM_URL` / `XBIN_LLM_MODEL` / `XBIN_LLM_API_KEY` (and any names the manifest's `[llm] env` maps them to). `--network host` is why a worker can reach a service on the host at `127.0.0.1`.
- **Heavy or licensed base images**: a plugin whose image the orchestrator cannot build (because it extends a licensed or multi-hour base) ships a `.xbin-prebuilt` marker and its own `build.sh`. The orchestrator then reuses the existing image and skips the build entirely; if the image is missing it fails with a pointer to that `build.sh`.
- **Shared base bundles** (`plugins/_bases/<image>/`): when several plugins across different categories share one base image, its build scripts, shared helpers and docs live in a bundle there. Bundles name their build file `Dockerfile.base` precisely so the discovery walk — which keys on the exact name `Dockerfile` — never mistakes them for a plugin.
- **The shared LLM** (`src/xbin_orchestrator/llm.py`): one OpenAI-compatible gateway at `/api/v1/llm/v1/...` in front of a single upstream. It fills in the fleet model, holds the upstream credential, caps concurrency (`XBIN_LLM_MAX_CONCURRENCY`) and counts usage per caller. With no `XBIN_LLM_UPSTREAM` set it manages a local server, adopting one on `:11434` or starting the `xbin-llm` container and pulling the model, the first time a plugin declaring `[llm]` starts. See [`sdk_reference.md`](sdk_reference.md#-using-an-llm).
- **Worker env passthrough**: `XBIN_WORKER_ENV_PASSTHROUGH` is an operator-specified comma-separated allowlist of env vars forwarded from the orchestrator into every worker container when set. Empty by default. This is how a plugin's runtime knobs get tuned at fleet start without any plugin-specific variable name living in the core.

## Notable gotchas

- **`main()` calls `r.flushdb()` on every startup** — launching the orchestrator wipes all blackboard state.
- The orchestrator manages Redis itself: if none is running and it's not inside Docker, it `docker run`s `xbin-redis`.
- `sdk.py` (and `main.py`) has a two-path import fallback to cope with protobuf's flat import scheme; keep both paths working when touching imports.
- Editing the dashboard means editing the large HTML/JS string literal inside `main.py:dashboard()`. Cytoscape.js is still loaded from a CDN.
- Workers reach the SDK singleton either via module helpers (`xbin.post_result(...)`) or `from xbin.sdk import _current_worker`. Prefer the module helpers: they resolve the live singleton at call time, whereas a module-level `from xbin.sdk import _current_worker` binds the name to `None` because the import runs before the decorator sets it.
- **reference-binary convention**: on upload the orchestrator saves an optional uploaded reference as `<binary-stem>.reference` next to the target. Plugins that compare a target against a known-good build look for that sibling and fall back to their own default when it is absent.

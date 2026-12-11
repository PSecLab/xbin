# AGENTS.md — authoring plugins

Everything an analysis tool needs lives in its own directory. If you find
yourself editing `src/`, `tests/`, `docs/` or the `Makefile` to make one plugin
work, that is the signal to add a generic declaration instead — see
[the rule](../AGENTS.md#the-rule-that-shapes-this-repo).

## Layout

```
plugins/
  _bases/<image>/          shared base-image bundle (NOT a plugin)
    build.sh Dockerfile.base <shared helpers>.py preflight_checks.py
    README.md AGENTS.md
  <category>/<tool>/       one plugin
    <tool>_worker.py       @xbin.plugin class + xbin.start_worker()
    Dockerfile             required -- this file is what discovery keys on
    xbin-plugin.toml       optional manifest (declare a weight at minimum)
    README.md              what it does, its base image, how to run it standalone
```

`<category>` is the *question the tool answers*, not the tool's family — tools in
the same category compete on the blackboard. The categories with a standard result
format are listed in [`docs/result_formats.md`](../docs/result_formats.md) (per function:
`function_boundary`, `cfg_generation`, `call_graph`, `function_prototype`,
`decompilation`, `signature_matching`, `symbol_matching`, `function_capabilities`,
`equation_recovery`; per address: `indirect_branch`, `strings`; per symbol: `imports`,
`exports`; per binary: `binary_properties`). Add a new one by using it; nothing in the
core enumerates plugins.

**Several tools, one base.** A tool that serves several categories (Ghidra, angr,
radare2, LIEF) gets a base-image bundle in `plugins/_bases/<tool>/` -- the tool, the
SDK's transport dependencies and a shared `<tool>_helpers.py` (address translation, one
place to open and analyse a binary) -- and one thin plugin per category built `FROM` it.
Import tool modules and helpers inside your handlers, not at module top: the metadata
tests import every worker without the tool installed.

**Keep a plugin flat.** The layout above is the whole of it — a worker, a
Dockerfile, a manifest, a README, and for a prebuilt plugin its `build.sh` and
`.xbin-prebuilt`. Do not add subdirectories to a plugin; if you are reaching for
one, the material probably belongs in a `plugins/_bases/<image>/` bundle shared
with the rest of its family, or in the tool's own upstream repo behind a
submodule. And never add a directory to the repo root — see
[the root-folder rule](../AGENTS.md#do-not-add-folders-to-the-repo-root).

## The three self-descriptions must agree

A plugin describes itself in three places, and the orchestrator prefers the most
explicit: **manifest > decorator > directory name**.

```python
@xbin.plugin(name="my_matcher", category="signature_matching",
             display_name="My Matcher", description="...")
```
```toml
name     = "my_matcher"
category = "signature_matching"
```

`tests/test_plugin_metadata.py` fails if they disagree — a mismatch means
results get scored under one backend name and displayed under another.

## The manifest (`xbin-plugin.toml`)

How a plugin declares what the core would otherwise hardcode. All optional, but
**always declare `weight`** — without it the backend silently scores at the 0.5
fallback.

```toml
name     = "my_matcher"
category = "signature_matching"
weight   = 0.95          # multiplier on raw confidence when scoring hypotheses
shm_size = "1g"          # only if the worker boots an emulator or similar
tiers    = ["smoke"]     # e2e tiers this plugin belongs to
e2e_timeout = 1800       # this plugin's contribution to the tier's timeout
consumes = ["function_boundary"]   # you read these categories: run after their producers

[accepts]                # only these binaries; omit for any
formats = ["elf"]
arches  = ["arm"]

[[mounts]]               # host cache dir -> container path, survives restarts
cache  = "job_outputs"   # a plain name; becomes <CACHE_DIR>/job_outputs
target = "/opt/mytool/job_outputs"

[[host_mounts]]          # a host install: mounted at its own path when the operator sets the var
env = "MYTOOL_HOME"      # never write the host path itself into the manifest

[llm]                          # you use the fleet's shared LLM -- never ship an endpoint

[display.signature_matching]   # how your results read; one table per category you post to
headline = ["{name} — {notes|section:Summary}", "{name}"]
prompt   = ["In one sentence, describe what the function '{name}' does."]
details  = [{ field = "name", label = "Identity" }, "notes"]
```

**Need an LLM?** Declare `[llm]` and call `xbin.llm(prompt)`, catching
`xbin.LLMError`. Do not install a model server, hard-code an endpoint or model,
or bake a key into your image: the orchestrator runs one gateway for the fleet
and brings it up when you start. If your tool reads its own variables, map them
with `[llm] env = { url = "...", model = "...", api_key = "..." }`. See
[`docs/sdk_reference.md`](../docs/sdk_reference.md#-using-an-llm).

Without `[display.<category>]` your results show as a JSON preview. The core
never learns your `result_data` field names any other way -- see
[`docs/sdk_reference.md`](../docs/sdk_reference.md#presenting-results-displaycategory).

Read by [`src/xbin_orchestrator/plugin_manifest.py`](../src/xbin_orchestrator/plugin_manifest.py).

## The Triad

- **Analyzer/Producer** — `on_new_binary(binary_path, requested_goals)` → `xbin.post_result(item_key, data, confidence)`. The orchestrator calls it (a `RUN` event) when your inputs are ready; raise to report failure, don't swallow it. Implement `on_refine(binary_path, items)` if you can re-examine single items (e.g. "is there a function at this address?"): after the first pass you are asked about other tools' uncorroborated claims and about disputes, and agreement raises the claim's score. In a known category, follow its [standard result format](../docs/result_formats.md): key by what the category's items are (a function's link-time entry address, an address, a symbol name or a property name), put the claim in the standard field, extras alongside. A result that breaks it is rejected (`post_result` returns `False` and prints why); `xbin.check_result(...)` runs the same check in a plugin's own tests.
- **Verifier** (`is_validator=True`) — implement `on_verify(task)` and submit with `task.submit(hypothesis_id, verdict, receipt)`. Attaches an immutable `PASS`/`FAIL`/`ABSTAIN` stamp; **never** changes scores. Check every candidate in the task (not just the top one) against the original binary, state the proposition each receipt tests, and `ABSTAIN` with a reason on what you cannot decide — never a schema or decoding `PASS` in its place. Declare your budget in `[verification]`. The contract (identity, receipts, scopes, staleness, budgets): [`docs/verification.md`](../docs/verification.md). The older `on_update(...)` → `xbin.submit_verification(...)` path still works but gets no drain or frozen identity. Build on [`_bases/verification/`](_bases/verification/README.md) (image access at link-time addresses, decoding, function-interface analysis, original-code execution, receipts, `LocalTask` for plugin-local tests) rather than re-deriving those per plugin.
- **Ranker** (`is_ranker=True`) — `on_update(...)` → `xbin.update_rank(item_key, target_id, new_score, binary_id=..., expected_revision=...)`. The only role allowed to set scores or ordering. Start from each hypothesis's `base_score`, use only current receipts on the ranked proposition, and pass the revision you read so a stale computation is rejected. `vrank.RuleRanker` in the verification bundle implements the documented rule; a ranker plugin declares only its category and check allowlist.

### `on_update` fires for two different events — handle both

`on_update(category, item_key, new_hypothesis, top_hypothesis)` is called for a
new *result* and for a new *verification stamp*, and the two carry different
payloads:

| Trigger | `new_hypothesis` | `top_hypothesis` |
|---|---|---|
| `post_result` | the posted hypothesis | current top |
| `submit_verification` | **`None`** — a stamp is not a hypothesis | current top, or `None` if the item has none |

**Always guard both parameters.** A verifier that dereferences `new_hypothesis`
unconditionally crashes on the echo of *its own first stamp* and its container
exits — the event loop does not survive an exception in your handler.

```python
def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
    if not top_hypothesis:
        return
    if not new_hypothesis:
        return      # verification-triggered; skip it unless you want stamps
    ...
```

A **verifier** normally wants to skip verification-triggered updates (there is
nothing new to judge). A **ranker** that scores by stamp count wants the
opposite — keep those events, but still guard `top_hypothesis`.

`post_result(..., category=...)` lets one worker post to a different blackboard
than its own, so a tool answering two questions contributes to both without
registering twice.

## Build & runtime

- **SDK injection**: the orchestrator copies your plugin dir into a temp build context and injects `src/` (the SDK), `pyproject.toml` and `README.md`. That's why `COPY src /opt/xbin_sdk` works even though `src/` isn't in your directory. Put it on `PYTHONPATH` rather than `pip install .` to keep the orchestrator's server deps out of the worker.
- **Containers** run with `--network host`, `uploads/` at `/app/uploads`, your declared cache mounts, and `XBIN_ORCHESTRATOR` / `REDIS_HOST` set. Host services are reachable at `127.0.0.1`.
- **Heavy or licensed images**: ship a `.xbin-prebuilt` marker plus your own `build.sh`. The orchestrator then reuses the existing image and skips the build; if the image is missing it errors with a pointer to your `build.sh`. `function_boundary/binja/` is the reference example.
- **Shared base images**: when several plugins across categories share one base, put its build scripts, shared helpers and docs in `plugins/_bases/<image>/`. Name the build file **`Dockerfile.base`** — discovery keys on the exact name `Dockerfile`, so a bundle with a plain `Dockerfile` would appear as a phantom plugin.
- **Worker tunables**: don't add env var names to the core. The operator forwards them via the generic allowlist `XBIN_WORKER_ENV_PASSTHROUGH=VAR1,VAR2`.

## Contributing checks and fixtures

- `preflight_checks.py` — `checks(tier, ctx) -> list[Check]`, discovered and run by `xbin_orchestrator/preflight.py`. `ctx` supplies `ctx.run`, `ctx.port_open`, `ctx.Check`, `ctx.PASS/FAIL/WARN`, `ctx.repo_root`, so you import nothing from the core. Give every check its own remediation string.
- `stage.sh` — stages test fixtures into `uploads/`. `make stage` runs every one it finds. Copy files rather than symlinking: `uploads/` is bind-mounted into containers and an external symlink dangles inside them.

## Gotchas

- Resolve the SDK singleton at call time: use `xbin.post_result(...)`. A module-level `from xbin.sdk import _current_worker` binds to `None`, because the import runs before the `@xbin.plugin` decorator sets it.
- Defer heavy imports (analysis frameworks, JVMs, native libs) into the callbacks. The orchestrator and the test suite import worker modules statically to read their metadata, and must be able to do so without your stack installed.
- Docs go in your plugin's `README.md` / `KNOWN_ISSUES.md`, not in the root `docs/`.

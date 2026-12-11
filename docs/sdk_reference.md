# xbin SDK Reference Guide

The `xbin` SDK is a reactive, event-driven framework that allows you to build binary analysis plugins that collaborate via a central blackboard.

## 🏗️ System Architecture

The following diagram illustrates how the **Orchestrator**, **Redis (Blackboard)**, and **Workers** interact:

```text
       +-----------------------+
       |     User Dashboard    |
       |  (FastAPI + Web UI)   |
       +-----------+-----------+
                   | (REST)
       +-----------v-----------+          +-----------------------+
       |     ORCHESTRATOR      | <------> |   REDIS BLACKBOARD    |
       |    (Message Router)   |  (gRPC)  |   (State & Pub/Sub)   |
       +-----------+-----------+          +-----------------------+
                   |
     +-------------+-------------+-------------+
     |             |             |             |
+----v-----+  +----v-----+  +----v-----+  +----v-----+
| Worker A |  | Worker B |  | Validator|  |  Ranker  |
| (Tool A) |  | (Tool B) |  | (Checks) |  | (Judges) |
+----------+  +----------+  +----------+  +----------+
```

## 🔄 The Analysis Lifecycle

0. **Orchestrator** plans the upload and dispatches each producer's part when
   its inputs are ready (see [Planning and refinement](architecture.md#planning-and-refinement)):
   that is what calls `on_new_binary`, and later `on_refine`.
1. **Producer** (Analyzer) posts a new hypothesis.
2. **Orchestrator** saves it and broadcasts a `BLACKBOARD_UPDATE`.
3. **Validator** hears the update and decides to "vouch" for it.
4. **Ranker** hears the vouch, applies a custom heuristic, and issues an `update_rank` command.
5. **Orchestrator** applies the new score.

```text
 [ ANALYZER ]          [ ORCHESTRATOR ]          [ VALIDATOR ]          [ RANKER ]
      |                      |                        |                     |
      | -- post_result() --> |                        |                     |
      |                      | -- on_update event --> |                     |
      |                      |                        | -- validation() --> |
      |                      | <----------------------+                     |
      |                      | -- on_update event ------------------------> |
      |                      |                                              |
      |                      | <----------------------- update_rank() ------|
      |                      | -- Score Overridden! --> [ DASHBOARD / UI ]  |
```

## 🚀 Quick Start Example: "The Hello World Worker"

This example shows a plugin that identifies a "Hello World" string and a validator that confirms it.

### The Analyzer (Producer)
This tool searches for a specific string and posts a symbol hypothesis.

```python
import xbin

@xbin.plugin(name="hello_finder", category="symbol_matching")
class HelloFinder:
    def on_new_binary(self, binary_path, requested_goals):
        if "symbol_matching" not in requested_goals:
            return

        with open(binary_path, "rb") as f:
            data = f.read()
            if b"Hello, World!" in data:
                # We found it! Post the result to the blackboard
                xbin.post_result(
                    item_key="0x401000", 
                    data="main_entry_greeting", 
                    confidence=0.8
                )

if __name__ == "__main__":
    xbin.start_worker()
```

### The Validator (Verifier)
### The Verifier
This tool listens for `hello_finder`'s output and attaches an immutable verification stamp.

```python
import xbin

@xbin.plugin(name="hello_verifier", category="symbol_matching", is_validator=True)
class HelloVerifier:
    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        # If the new finding is our target string, attach a PASS stamp!
        if category == "symbol_matching" and new_hypothesis and new_hypothesis['data'] == "main_entry_greeting":
            xbin.submit_verification(
                target_id=new_hypothesis['id'],
                verdict="PASS",
                confidence=0.95,
                evidence="String match verified in target binary"
            )

if __name__ == "__main__":
    xbin.start_worker()
```

### The Ranker (Judge)
Rankers listen to hypotheses and verification stamps and apply global ranking heuristics. Only rankers can modify scores or ordering.

```python
import xbin

@xbin.plugin(name="hello_ranker", category="symbol_matching", is_ranker=True)
class HelloRanker:
    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        # We only care about symbol matching updates
        if category != "symbol_matching":
            return

        # Fetch blackboard state to inspect verifications
        state = xbin.get_analysis(category, item_key)
        if not state:
            return

        verifications = state.get("verifications", [])
        # Heuristic: If we have a PASS verification, boost the hypothesis score
        if any(v["verdict"] == "PASS" for v in verifications if v["target_id"] == top_hypothesis['id']):
            xbin.update_rank(item_key, top_hypothesis['id'], 2.0)

if __name__ == "__main__":
    xbin.start_worker()
```

---

## 🛠️ API Reference

### Decorator: `@xbin.plugin`
Registers your class with the orchestrator.
- `name` (str): Unique tool ID.
- `category` (str): Blackboard category (e.g., `cfg_generation`).
- `is_validator` (bool): Set to `True` for verification-only tools.
- `is_ranker` (bool): Set to `True` for tools that judge and re-rank hypotheses.

### Callbacks (Implemented in your class)

#### `on_new_binary(self, binary_path, requested_goals)`
Called when the orchestrator dispatches this binary to you: after upload, once
every category you `consume` is finished. `binary_path` is the path inside the
container; `requested_goals` the categories planned for it (it includes yours).
Return normally when done; raise to report failure. The SDK reports progress.

#### `on_refine(self, binary_path, items)` (optional)
Called after the first pass with results to re-examine:
`items = [{"category", "item_key", "reasons", "producers", "claims"}]`, where
`reasons` are `uncorroborated` (another tool's claim you did not make),
`conflicted` or `failed_verification`. Analyse exactly those items and post
what you find; agreement corroborates, a different answer is a real dispute.
A plugin without it is not asked again.

#### `on_update(self, category, item_key, new_hypothesis, top_hypothesis)`
Called every time the blackboard changes. Use this to build collaborative tools, Verifiers, or Rankers.

### Methods (via `xbin` module)

#### `xbin.post_result(item_key, data, confidence, category=None)`
Submit a new producer hypothesis. Returns `True` if it was recorded.
- `item_key`: The subject. In a known category, what its items are: a function's entry address or another address (an `int` or a hex string), a symbol name, or a property name; the orchestrator canonicalizes it (see [Result formats](result_formats.md)).
- `data`: A JSON-serializable object. In a known category it must follow the category's [standard result format](result_formats.md); a result that breaks it is rejected, and `post_result` returns `False` and prints the reasons.
- `confidence`: Your certainty (0.0 to 1.0).
- `category`: Post to another category than the plugin's own.

#### `xbin.functions(binary_id=None)`
Everything known about each function of a binary (default: the one this worker is handling), in the standard format only: `{"binary", "functions": [{"address", "findings": {category: {"status", "best", "alternatives"}}}]}`. A plugin that builds on other tools' results should read them here rather than with `get_analysis`: it names no tool and carries no tool-specific fields. See [Reading results](result_formats.md#reading-results).

#### `xbin.check_result(category, item_key, data)`
What the orchestrator would object to in this result: a list of problems, empty when it conforms (or the category has no standard). Use it in a plugin's tests.

#### `xbin.canonical_address(value)`
The standard spelling of an address (`0x401000`) from an `int` or hex string, or `None`.

#### `on_verify(self, task)` (verifiers)
The preferred verifier hook. The SDK calls it on a background thread with a
`xbin.VerificationTask`: one item's hypotheses and every distinct producer
payload (`task.payloads(hyp)` -> `[(digest, data, producers)]`), the stamps
already on it, the binary (`task.binary_path`, `task.binary`), and the
`binary_id` / `context_id` / `revision` frozen when it was scheduled. Submit
with `task.submit(hypothesis_id, verdict, receipt, payload_digest=None)`.
Respect `task.time_left()` and `task.check_seconds`. Items are scheduled on
new candidates and payloads, on `recheck` events (a dependency changed), and
by the plan's `verify` drain. See [Verification](verification.md).

#### `xbin.submit_verification(target_id, verdict, confidence=None, evidence=None, item_key=None, category=None, binary_id=None, context_id=None, payload_digest=None)`
Specifically for Verifiers. Attaches an immutable verification stamp to an explicit hypothesis target ID without modifying hypothesis scores.
- `target_id`: Explicit immutable ID of the hypothesis being verified (alias `"TOP"` is rejected).
- `verdict`: `"PASS"`, `"FAIL"`, or `"ABSTAIN"`.
- `confidence`: Optional float confidence level (0.0 to 1.0).
- `evidence`: a receipt dict (serialized for you) or text; text is legacy evidence and is never counted.
- `binary_id` / `context_id` default to the event being handled; `payload_digest` names the payload checked.

#### `xbin.update_rank(item_key, target_id, new_score, *, binary_id=None, context_id=None, expected_revision=None, selected_payload=None, basis=None)`
Specifically for Rankers. Updates the score of a hypothesis; returns False if rejected.
- `expected_revision`: the item `revision` the computation read; a newer item rejects it as stale.
- `selected_payload`: the payload digest the standard view should serve.
- `basis`: a dict explaining the score (shown as `rank_basis`).

#### `xbin.binary_path(binary_id=None)` / `xbin.analysis_context(binary_id=None)`
Where a binary's bytes are inside the worker, and its record (format, arch,
bits, endian, filename, `context_id`).

#### `xbin.get_analysis(category, item_key=None)`
Fetch current results from the blackboard.
- `category`: The blackboard category to query.
- `item_key`: Optional. Filter for a specific item.

#### `xbin.llm(prompt, system=None, messages=None, model=None, max_tokens=512, temperature=0.0)`
Ask the fleet's shared LLM and return the reply text. See [Using an LLM](#-using-an-llm).

---

## 🤖 Using an LLM

xbin runs **one LLM endpoint for the whole fleet**, so a plugin never installs,
starts or configures a model server, and never carries an endpoint, model name
or API key in its image.

```python
import xbin

try:
    explanation = xbin.llm(f"Explain this expression: {expr}", system="Be brief.")
except xbin.LLMError as e:          # gateway down, upstream down, timeout...
    explanation = None              # degrade; an exception in a callback kills the worker
```

Declare that your plugin uses it, in `xbin-plugin.toml`:

```toml
[llm]
```

That is all. When the plugin starts, the orchestrator brings the LLM up first.
With nothing configured, it starts a server in a container (`xbin-llm`) and
downloads the fleet model, once. If a server is already listening on `:11434`,
it uses that one instead but never modifies it. When that server lacks the
fleet model, the orchestrator reports what it has: pull the model there, or
set `XBIN_LLM_MODEL` to one of them.

**How it works.** The orchestrator serves an OpenAI-compatible gateway at
`/api/v1/llm/v1/...` and passes it to every worker as `XBIN_LLM_URL`,
`XBIN_LLM_MODEL` and `XBIN_LLM_API_KEY`. The key is a caller tag
(`xbin-<backend>`) for usage accounting, not a secret. The gateway:

- fills in the fleet model when a request names none;
- adds the real upstream credential, which never enters a worker;
- caps concurrent upstream requests and queues the rest;
- passes streaming and every other endpoint straight through.

**Bringing your own client.** Any OpenAI-compatible library works: use
`xbin.llm_config()` for `url` / `model` / `api_key`. If your tool reads its own
environment variables, map the gateway onto them instead of hard-coding an
endpoint:

```toml
[llm]
env = { url = "MYTOOL_BASE_URL", model = "MYTOOL_MODEL", api_key = "MYTOOL_KEY" }
required = false   # only wire the variables in; don't bring the LLM up on start
```

**Operators** configure it once, on the orchestrator. All settings are optional:

| Variable | Default | Meaning |
|---|---|---|
| `XBIN_LLM_UPSTREAM` | unset (managed local server) | OpenAI-compatible base URL (`.../v1`) of an existing server, local or hosted |
| `XBIN_LLM_MODEL` | `qwen2.5-coder:7b` | Fleet default model |
| `XBIN_LLM_API_KEY` | none | Credential sent upstream |
| `XBIN_LLM_MAX_CONCURRENCY` | `4` | Upstream requests in flight at once |
| `XBIN_LLM_TIMEOUT` | `600` | Seconds per upstream request |
| `XBIN_LLM_AUTOSTART` | `1` | `0` never starts a server automatically |
| `XBIN_LLM_GPU` | `auto` | `auto` uses `--gpus all` when Docker has the nvidia runtime |
| `XBIN_LLM_IMAGE` | `ollama/ollama` | Image for the managed server |

`OLLAMA_URL` / `OLLAMA_MODEL` still work as fallbacks. Downloaded models live in
`<CACHE_DIR>/llm` and survive restarts. When the orchestrator itself runs in a
container (`docker compose`), it cannot manage a local server, so set
`XBIN_LLM_UPSTREAM`. `GET /api/v1/llm/status` (or `libxbin`'s
`client.llm_status()`) shows where the gateway points, whether the upstream
answers, the queue depth and per-plugin usage. `make preflight` checks it for
any tier with a plugin that requires it.

---

## 📋 The Plugin Manifest (`xbin-plugin.toml`)

Drop this next to your `Dockerfile`. It is how a plugin declares the things the
orchestrator would otherwise have to hardcode about it — which is what keeps the
core free of any knowledge of your tool.

Every field is optional; a plugin with no manifest still works and keeps the
defaults. **Always declare `weight`**, though: without it your backend silently
scores at the `0.5` fallback.

```toml
name     = "my_matcher"          # backend name; overrides the decorator + dir name
category = "signature_matching"  # blackboard category
weight   = 0.95                  # multiplier on raw confidence when scoring (0.0-1.0)
shm_size = "1g"                  # only if the worker boots an emulator or similar
tiers    = ["smoke", "full"]     # e2e tiers this plugin belongs to
e2e_timeout = 1800               # this plugin's contribution to the tier's timeout
env_passthrough = ["MYTOOL_MODE"]    # orchestrator variables forwarded when set
consumes = ["function_boundary"]     # categories whose results you build on

[accepts]                        # the binaries you can analyse; omit for any
formats = ["elf"]                # elf, pe, macho, raw
arches  = ["arm", "aarch64"]     # arm, aarch64, x86, x86_64, mips, riscv, powerpc, ...

[[mounts]]                       # persistent cache, survives container restarts
cache  = "job_outputs"           # plain dir name; becomes <CACHE_DIR>/job_outputs
target = "/opt/mytool/job_outputs"   # absolute path inside the container

[[host_mounts]]                  # an existing install the operator points at
env       = "MYTOOL_HOME"        # set on the orchestrator; mounted at that same path
read_only = true                 # default

[llm]                            # uses the fleet's shared LLM (see "Using an LLM")

[display.signature_matching]     # how results posted to this category read
headline = ["{name} — {notes|section:Summary}", "{name}"]
prompt   = ["In one sentence, describe what the function '{name}' does."]
details  = [{ field = "name", label = "Identity" }, "notes"]
```

| Field | Default | Effect |
|---|---|---|
| `name`, `category` | decorator, then directory names | Discovery precedence is **manifest > decorator > directory**. |
| `weight` | `0.5` | Feeds `BACKEND_WEIGHTS`; an operator can override with `XBIN_BACKEND_WEIGHTS` (JSON). |
| `shm_size` | `1g` (or `XBIN_DEFAULT_SHM_SIZE`) | `docker run --shm-size`. Docker's own default is 64M. |
| `tiers` | none | Tier membership for `tests/e2e_driver.py`. A tier's fleet, required categories and timeout are all derived from these. |
| `e2e_timeout` | `1800` | A tier's timeout is the max over its member plugins. |
| `[[mounts]]` | none | `cache` must be a plain directory name and `target` an absolute path, or the entry is rejected. |
| `[[host_mounts]]` | none | For tools installed on the host whose installs record absolute paths. When the operator sets `env` to an existing absolute directory, it is mounted at the same path in the container and the variable is forwarded; unset, nothing is mounted and the orchestrator logs which variables are missing. The manifest never names a host path. |
| `env_passthrough` | none | Orchestrator variables forwarded to the container when set (tool knobs). Top-level key: put it before any `[table]`. |
| `consumes` | none | Categories you read: planned with you, and you run after their producers finish. Top-level key. |
| `[accepts]` | any binary | `formats` / `arches` you can analyse; for other binaries you are skipped with the reason. An architecture that could not be read is not held against you. |
| `[display.<category>]` | JSON preview | How results in `<category>` read. See below. |
| `[llm]` / `llm = true` | none | Uses the fleet's shared LLM: brought up before the plugin starts; `env` maps it onto the tool's own variable names; `required = false` only wires it in. See [Using an LLM](#-using-an-llm). |

The manifest is surfaced on `/api/v1/plugins/available` and through
`libxbin`'s `PluginInfo` (`weight`, `tiers`, `consumes`, `accepts`).

### Presenting results: `[display.<category>]`

The core knows no category's `result_data` schema, so a plugin says how its
results read to people. Key the table by the category you post to; a plugin that
posts to two categories (`post_result(..., category=...)`) declares both.

| Key | Used for | Without it |
|---|---|---|
| `headline` | The one-liner on the results table (`display_summary` in `/results`) | A JSON preview |
| `prompt` | The prompt `/summary` sends to the LLM endpoint (`XBIN_LLM_URL` / `XBIN_LLM_MODEL`) | `/summary` returns the headline |
| `details` | Which fields the details view (`/display`) lists, in order, with labels | Every non-empty field, by name |

`headline` and `prompt` are ordered lists of templates, and the first that
renders wins. A template renders only if every field it names is present and
non-empty. An entry can also be a table, `{ template = "...", requires = ["field"] }`,
to require fields the text does not show. Placeholders:

- `{field}`: a top-level field of `result_data`.
- `{field|section:Heading}`: the prose under a markdown `Heading` in that field,
  or its first prose line when the heading is absent.
- `{{` / `}}`: literal braces.

When several plugins declare the same category, the declaration of the backend
that produced the hypothesis is used, else the first one found. Declare it in
every plugin that posts to the category, so each still renders after the others
are removed. `tests/test_plugin_metadata.py` fails on a malformed entry.

### Beyond the manifest

Two more things a plugin can contribute, both discovered by filename:

- **`preflight_checks.py`** — expose `checks(tier, ctx) -> list[Check]` and
  `xbin_orchestrator/preflight.py` will run it. `ctx` supplies `ctx.run`, `ctx.port_open`,
  `ctx.Check`, `ctx.PASS/FAIL/WARN` and `ctx.repo_root`, so you import nothing
  from the core. Give each check its own remediation string.
- **`stage.sh`** — stages test fixtures into `uploads/`; `make stage` runs every
  one it finds.

### Shared base images

When several plugins share one heavy base image, put its build scripts, shared
helpers and docs in `plugins/_bases/<image>/`, and name the build file
**`Dockerfile.base`**. Discovery keys on the exact filename `Dockerfile`, so a
bundle containing one would be picked up as a phantom plugin.

If the orchestrator cannot build your image at all (a licensed or multi-hour
base), ship a `.xbin-prebuilt` marker plus your own `build.sh`: the orchestrator
then reuses the existing image and skips the build, and errors with a pointer to
your `build.sh` if the image is missing.

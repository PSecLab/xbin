# xbin | The Intelligent Binary Analysis Blackboard

**xbin** is a decentralized, competitive, and collaborative orchestration framework for binary analysis. 

Instead of a monolithic analyzer, **xbin** uses a **Blackboard Architecture**. Multiple specialized analysis workers (angr, radare2, FLIRT, LLMs) "bid" on binary properties (symbols, CFGs, etc.) by posting hypotheses to a central blackboard. The orchestrator acts as a referee, calculating consensus and notifying the fleet of updates.

## 🧠 Motivation: Why xbin?

Traditional binary analysis tools are often isolated silos. **xbin** changes this by fostering an ecosystem where:
- **Tools Compete**: Multiple backends can solve the same problem (e.g., CFG generation). The blackboard uses weighted confidence to determine the "truth."
- **Tools Collaborate**: A symbol matcher can wait for a CFG generator to finish and then use that graph as context for better matching.
- **Tools Validate**: Specialized plugins can sanity-check or "vouch" for the findings of other tools, preventing "hallucinations".
- **Tools Judge**: "Ranker" plugins dynamically adjust the consensus math based on local heuristics (e.g., heavily rewarding a finding if two specific backends agree).
- **Agentic Ready**: Designed for human-in-the-loop or AI-agent arbitration when tools disagree (Conflict Resolution).
- **Reactive**: The system is entirely event-driven via Redis Pub/Sub. When a binary is uploaded, the fleet reacts instantly.

## 🚀 Features

- **Multi-Analysis Support**: Separate blackboards for `symbol_matching`, `cfg_generation`, `decompilation`, and more.
- **Standard result formats**: in the known analyses (function boundaries, CFGs, signature/symbol matching, equation recovery) every tool keys results by function address and states its claim the same way, so results from different tools line up and agreeing tools reinforce one hypothesis. The orchestrator enforces it. See [Result formats](docs/result_formats.md).
- **Tool-independent results**: `client.functions()` returns one record per function joining every known analysis's answer, in the standard format only, so downstream code never depends on which tools ran. `xbin-report` is a ready-made report and exporter built on it.
- **The Triad Architecture**: Build tools as **Producers** (Analyzers), **Verifiers** (Validators), or **Judges** (Rankers).
- **Consensus Visualizer**: Interactive Cytoscape.js graphs that show "vouches" (which tools agreed on which node/edge), checkmarks for verified results, and the active Ranker algorithm.
- **Reactive SDK**: A class-based Python SDK that abstracts away all gRPC/Docker boilerplate.
- **Dynamic Orchestration**: The orchestrator manages its own Redis and sibling plugin containers.
- **Health Monitoring**: Real-time heartbeats and visual "pulse" animations on the dashboard.
- **Shared LLM, zero setup**: one OpenAI-compatible gateway for the whole fleet. A plugin declares `[llm]` and calls `xbin.llm(prompt)`; the orchestrator starts a local model server (or points at yours) and queues requests. See [Using an LLM](docs/sdk_reference.md#-using-an-llm).

## 🛠️ Installation

```bash
# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Development Mode (Recommended): Live source edits take effect immediately
pip install -e .

# Production / Deployment Mode: Standard static installation for production servers or Docker images
pip install .
```

## 🐍 Python Client Library (`libxbin`)

`xbin` provides a Python frontend library (`libxbin`) for programmatically controlling the orchestrator and reading blackboard results in custom Python scripts:

```python
import libxbin

# Connect to running orchestrator
client = libxbin.connect("http://localhost:8000")

# Dispatch binary analysis job
job = client.analyze("firmware.elf", goals=["cfg_generation", "function_boundary"])
results = job.wait_for_results(timeout=60)

# Retrieve consensus CFG graph & function boundaries programmatically
boundaries = client.get_function_boundaries()
cfg = client.get_cfg("0x400000")
```

For complete documentation, see the **[libxbin Guide](docs/libxbin_guide.md)** and runnable demo in **[`examples/libxbin_demo.py`](examples/libxbin_demo.py)**.

## 🧩 External Plugins

Plugins do not have to live in this repo. Point the orchestrator at a plugin
checked out anywhere and it discovers it from the `@xbin.plugin` decorator,
injecting the SDK into the build for you:

```bash
xbin-orchestrator --plugin ~/xbin_external_example     # one plugin
xbin-orchestrator --plugin-dir ~/my-plugins            # a tree of them
```

See [xbin_external_example](https://github.com/PSecLab/xbin_external_example)
for a minimal standalone plugin repo.

A plugin whose image is too heavy for the orchestrator to build (e.g. one
extending a licensed base) can ship a `.xbin-prebuilt` marker and its own
`build.sh`. The orchestrator then reuses the existing image and skips the build
entirely.

Where several plugins share one heavy base image, that image's build scripts and
shared code live in a bundle under `plugins/_bases/<image>/` — so the whole
family stays self-contained and can be lifted out of the repo together.

## 🚥 Running an Analysis (end to end)

> 💡 **No binary handy?** A ready-to-use `sample.elf` is bundled in [`examples/`](examples/).

1. **Start the engine** and open the dashboard:
   ```bash
   xbin-orchestrator        # → http://localhost:8000
   ```
2. **Load the binary** — *Choose Binary*.
3. **Select goals**, or tick nothing for every analysis that applies to this
   binary. Asking for **Symbols** (`symbol_matching`) alone also plans
   **Boundaries**, because the symbol matcher builds on them.
4. **Start Analysis** 🚀 — the orchestrator plans the run (shown under the
   button), starts the plugins it needs, runs each once its inputs are done,
   then asks tools to re-examine results only one of them found or that they
   dispute. Add `--plugin <path>` at startup to bring in external ones.

## 👩‍💻 How to Add Your Own Tool

The `xbin` SDK makes it trivial to wrap any analysis script into a containerized worker. For a detailed guide and a "Hello World" example, see the **[SDK Reference Guide](docs/sdk_reference.md)**.

### 1. Write the Worker (Quick Example)
```python
import xbin

@xbin.plugin(name="my_analyzer", category="symbol_matching")
class MyAnalyzer:
    def on_new_binary(self, binary_path, requested_goals):
        # Known categories have a standard format: key by function address,
        # name the function in `known_function` (docs/result_formats.md).
        xbin.post_result(item_key=0x401000, data={"known_function": "main"}, confidence=0.9)

if __name__ == "__main__":
    xbin.start_worker()
```

### 2. Containerize It
Add a simple `Dockerfile` in your tool's directory:

```dockerfile
FROM python:3.11-slim
WORKDIR /app
RUN pip install xbin-orchestrator
COPY . .
CMD ["python", "my_worker.py"]
```

### 3. Declare it
Add an `xbin-plugin.toml` next to the Dockerfile so the orchestrator knows how to
weight and run your tool — this is how a plugin tells the core what it needs,
instead of the core hardcoding it:

```toml
name     = "my_analyzer"
category = "symbol_matching"
weight   = 0.9              # multiplier on your confidence when scoring (default 0.5)
```

See the [SDK Reference](docs/sdk_reference.md#-the-plugin-manifest-xbin-plugintoml)
for every field.

### 4. Register
Drop your folder into `plugins/<category>/`. The orchestrator will automatically find it and show a **Start** button on the dashboard.

A runnable copy-paste starting point lives in
[`examples/hello_plugin/`](examples/hello_plugin/).

## 📦 Out-of-Tree Plugins

You don't have to keep your plugins inside the `xbin` repository. You can develop them in their own standalone repositories and point the orchestrator to them:

```bash
# Load a standalone plugin folder
xbin-orchestrator --plugin /path/to/my_standalone_tool

# Load a collection of plugins from an external directory
xbin-orchestrator --plugin-dir /path/to/my_plugin_repo
```

When running out-of-tree:
- **Category Inference**: The orchestrator scans your code for `@xbin.plugin(category="...")`.
- **SDK Injection**: \`xbin\` automatically injects the SDK into the build context—no need to manually copy files.
- **Explicit Docker**: You must provide a \`Dockerfile\` in your plugin directory for dependency management.

## 🧪 Testing

The project includes an automated integration test suite using `pytest`. The tests verify the core Blackboard logic, including Analyzer submissions, Validator vouching, and Ranker overrides.

To run the test suite:
```bash
make setup          # .venv + pip install -e . pytest   (needs python >= 3.11)
make test           # fast, Docker-free lane
pytest -m e2e       # opt-in full-stack run against real plugin containers
```
The suite automatically spins up a background Orchestrator and isolated Redis instance for the duration of the run. It also enforces the project's layering rule — that the core names no specific analysis tool — in `tests/test_core_is_plugin_agnostic.py`.

See the [End-to-End Testing Guide](docs/e2e_testing.md) for the full walkthrough.

## 📡 The RPC Scheme

We use a generalized schema to support any type of analysis without changing the core protocol.

### gRPC Service
Defined in `orchestrator.proto`:
```protobuf
message PostResultRequest {
  string analysis_type = 1; // e.g. "cfg_generation"
  string item_key      = 2; // The subject: a function address in the known categories
  string result_data   = 3; // JSON-encoded analysis payload
  float confidence     = 4; // 0.0 to 1.0
  string backend_name  = 5; // e.g. "angr_cfg"
  string binary_id     = 6; // sha256 of the binary; filled in by the SDK
}
```

### Data Standards
Tools in one category compete only if they say the same thing the same way. xbin defines
and enforces the result format of 14 common analyses -- per function: boundaries, CFGs,
call graphs, prototypes, decompilation, signature and symbol names, capabilities and
recovered models; per address: indirect-branch targets and strings; per symbol: imports
and exports; per binary: hardening and build properties. See
[Result formats](docs/result_formats.md), which also lists the common analyses that have
no standard yet. Any other category is free-form.

> [!IMPORTANT]
> **Schema & Binding Synchronization**:
> Whenever you modify or extend the gRPC protocol (`orchestrator.proto`), REST endpoints, or category JSON payload schemas (`result_data`), you **MUST** update the corresponding Python client bindings and datatypes in `libxbin` ([`src/libxbin/models.py`](src/libxbin/models.py) and [`src/libxbin/client.py`](src/libxbin/client.py)) to keep external script bindings synchronized with the orchestrator.

---
📣 **Feedback Welcome!**
Our RPC and JSON schemes are evolving. If you have suggestions for better multi-tool data structures (especially for lifters and data-flow), please open an issue or reach out!

## 🏗️ Architecture

For the full picture — consensus math, the blackboard key conventions, and the
non-obvious parts of the plugin/Docker system — see the
**[Architecture Notes](docs/architecture.md)**.

The repo is organised around one rule: **the core knows nothing about any
specific analysis tool.** `src/`, `tests/` and `docs/` are tool-agnostic;
everything a tool needs — its build scripts, shared helpers, readiness checks,
documentation and issue log — lives in its own directory under `plugins/`. The
test suite enforces it.

- **Orchestrator**: FastAPI (REST/Web) + gRPC (Worker Comm) + Docker CLI (Container Management).
- **SDK**: A reactive wrapper using Redis Pub/Sub for events and gRPC for reporting.
- **Blackboard**: Redis-backed global state with per-category hypothesis tracking.

## License
MIT

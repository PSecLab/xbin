# `libxbin` — Python Frontend Client Library

`libxbin` is the official Python client library for interacting programmatically with the **xbin Multi-Analysis Blackboard Orchestrator**. 

With `libxbin`, external python scripts, CI pipelines, and automated reverse-engineering workflows can announce binaries, control plugin workers, retrieve consensus CFGs and function boundaries, and query blackboard hypotheses directly.

---

## 📦 Installation

`libxbin` is automatically installed when you install the `xbin-orchestrator` package:

```bash
pip install -e .
```

You can import it in any script via:

```python
import libxbin
```

---

## 🚀 Quick Start

### 1. Connecting to the Orchestrator

```python
import libxbin

client = libxbin.connect("http://localhost:8000")

if client.is_ready():
    print("Connected to xbin orchestrator!")
```

### 2. Submitting a Binary for Analysis

```python
# Upload binary and request specific analysis goals
job = client.analyze(
    "firmware.elf",
    goals=["cfg_generation", "function_boundary", "signature_matching"],
    reference_path="reference_build.elf"  # Optional reference binary
)

print(f"Submitted job for {job.filename}")

# Wait for analysis results (blocks up to 60s)
results = job.wait_for_results(timeout=60)
```

### 3. Reading Blackboard Hypotheses & Consensus Data

```python
# Fetch recovered function boundaries
boundaries = client.get_function_boundaries()
for b in boundaries:
    print(f"Function at {b.addr} (size: {b.size}b, hint: {b.name_hint})")

# Fetch consensus CFG for a function address
cfg = client.get_cfg("0x400000")
print(f"CFG Nodes: {len(cfg.nodes)}, Edges: {len(cfg.edges)}")
for edge_id, edge in cfg.edges.items():
    print(f"  {edge.source} -> {edge.target} (Confidence: {edge.avg_confidence*100:.0f}%)")

# Fetch all signature matching hypotheses
blackboard = client.get_blackboard("signature_matching")
for addr, item in blackboard.items():
    top = item.top_hypothesis
    print(f"Address {addr}: {top.backend} matched {top.data.get('known_function')} (Score: {top.score})")
```

### 4. Controlling Plugin Fleet

```python
# List discovered plugins and status
plugins = client.list_plugins()
for p in plugins:
    print(f"Plugin {p.name} [{p.category}] - {p.status}")

# Start or stop specific plugins
client.start_plugin("my_cfg_tool", "cfg_generation")
client.stop_plugin("my_other_cfg_tool", "cfg_generation")

# Start all plugins for a specific category
client.bulk_start("function_boundary")
```

---

## 🧭 Reading results through the standard

```python
from libxbin import XbinClient

view = XbinClient().functions()            # the current binary
for fn in view.functions:
    print(fn.address, fn.end, fn.name, fn.expression, fn.disputed)
    for category, finding in fn.findings.items():
        print("  ", category, finding.best.claim, "by", finding.best.producers)
```

`Function` has shortcuts for the known questions (`end`, `size`, `name`, `names`,
`cfg`, `expression`, `model`, `prototype`, `declaration`, `callees`, `decompiled`,
`capabilities`, `disputed`); `fn.claim(category)` works for any. Analyses that are not
about one function are under `view.items` (category -> `Item`s), with shortcuts:

```python
view.properties          # {"pie": True, "nx": True, "relro": "partial", "compiler": "gcc: ...", ...}
view.imports             # ["free", "malloc", "puts", ...]
view.exports             # {"main": "0x13a2", ...}
view.strings             # {"0x2017": "subtract", ...}
view.indirect_branches   # {"0x1343": ["0x1345", "0x134d", ...]}
view.item("imports", "puts").finding.best.producers
```

The `xbin-report` command is a complete example built only on this.

## 📚 API Reference Summary

| Method / Property | Description |
| :--- | :--- |
| `libxbin.connect(url, grpc_target)` | Factory function returning an `XbinClient` instance |
| `client.is_ready()` | Returns `True` if orchestrator is online |
| `client.health()` | Returns orchestrator and worker fleet health metadata |
| `client.list_plugins()` | Returns a list of `PluginInfo` objects |
| `client.start_plugin(name, category)` | Starts a worker plugin |
| `client.stop_plugin(name, category)` | Stops a worker plugin |
| `client.bulk_start(category=None)` | Bulk starts plugins |
| `client.bulk_stop(category=None)` | Bulk stops plugins |
| `client.analyze(path, goals=..., ...)` | Submits a binary for analysis and returns an `AnalysisJob` |
| `job.wait_for_results(timeout=60)` | Blocks until results populate on blackboard |
| `client.get_blackboard(category)` | Returns a dictionary of `BlackboardItem` objects for a category |
| `client.get_cfg(item_key)` | Returns `ConsensusCFG` with nodes & edges of the function at `item_key` (one graph per function) |
| `client.functions(binary_id=None)` | Returns a `FunctionView`: one `Function` per address with every known category's `Finding` (best claim, alternatives, status, producers, verifiers), standard fields only. Each `Answer` carries `verification` (a `Verification`: state, supported / contradicted properties, conflicts, and each `Check` with its scope, method, effect and summary), its served `payload` and `base_score`; `Finding.all_contradicted` says when no candidate survived the checks. **Build downstream analyses on this.** See [Reading results](result_formats.md#reading-results) and [Verification](verification.md) |
| `client.wait_for_verification(binary_id=None, timeout=3600)` | Block until the producers are done and verification has drained or stopped (`Plan.verification`: `VerificationProgress`) |
| `client.binaries()` | Returns `(current binary id, [Binary])`; a binary's id is the sha256 of its bytes |
| `client.get_standards()` | Returns the known categories' [standard result formats](result_formats.md) as the orchestrator enforces them |
| `client.get_function_boundaries()` | Returns a list of sorted `FunctionBoundary` objects |
| `client.get_summary(category, item_key)` | Returns a human-readable summary: the LLM's answer to the producer's declared prompt, else its declared headline |
| `client.get_display(category, item_key)` | Returns an `ItemDisplay`: the headline, and per hypothesis the labelled fields its producer declared plus the stamps on it |
| `client.llm(prompt, system=None, ...)` | Asks the fleet's shared LLM through the orchestrator's gateway |
| `client.llm_status()` | Returns `LLMStatus`: upstream, model, whether it answers, queue depth, per-plugin usage |
| `client.get_audit_trail(category)` | Returns raw audit trail logs for a category |
| `client.get_system_logs()` | Returns orchestrator system logs |
| `client.clear_session()` | Flushes blackboard data and resets session |

---

> [!IMPORTANT]
> **Schema & Binding Synchronization**:
> If you update or extend the underlying gRPC protocol (`orchestrator.proto`), REST API routes, or blackboard category JSON payload schemas (`result_data`), you **MUST** update the corresponding Python datatypes and bindings in `libxbin` ([`src/libxbin/models.py`](../src/libxbin/models.py) and [`src/libxbin/client.py`](../src/libxbin/client.py)) so that external scripts and integrations remain synchronized with the orchestrator.

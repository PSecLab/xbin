# Result formats for the known analyses

Tools in one category compete only if they say the same thing in the same way. For the
analyses xbin knows about, that shared language is fixed here and **enforced by the
orchestrator** on every `PostResult`. A tool that follows it automatically lines up
with every other tool in its category: same item, comparable claim, one consensus.

The single source of truth is
[`src/xbin_orchestrator/standards.py`](../src/xbin_orchestrator/standards.py). A
running orchestrator serves the same thing as JSON at `GET /api/v1/standards`
(`client.get_standards()` in libxbin).

## The rules every known category shares

Every known category answers a question **about one function**.

### `item_key`: the function's entry address

- **Canonical form:** lowercase hex, `0x` prefix, no zero padding, e.g. `0x401000`.
- **Accepted spellings:** the orchestrator normalizes what it receives. `0x00401000`,
  `0X401000` and the int `4198400` all become `0x401000`, so results from different tools
  land on one item. Lookups (REST, `SubmitVerification`, `UpdateRank`) accept any
  spelling too.
- **Link-time virtual addresses:** use the addresses written in the binary's own headers.
  - ELF: `p_vaddr`. Position-independent executables and libraries are therefore
    0-based.
  - PE: `ImageBase` + RVA.
  - Raw images: the load address the analysis was configured with.

  Many analysis frameworks load position-independent binaries at some other base (often
  `0x400000`), so a plugin built on one must translate back. Loading a file without
  parsing its headers gives file offsets, not addresses.
- **Thumb:** for Thumb code, clear bit 0. The function at `0x8000101` is `0x8000100`.

### `data`: a JSON object with a claim

- Each category defines its fields. Of those, the **claim** is what the tool asserts.
- **Two results with the same claim are one hypothesis:** the second tool is recorded as
  another *producer* of it, however much their evidence (names, explanations, raw tool
  output) differs. Two tools naming the same function are agreement, not a conflict. The
  hypothesis `id` is the hash of the claim.
- **Extra fields are allowed and kept:** put tool-specific evidence alongside the standard
  fields.
- **`null`, `""` and `[]` mean "not given"** and are dropped from standard fields.

### Errors and warnings

| Problem | Example | Outcome |
|---|---|---|
| **error**: the key or the claim is missing or malformed, so the result cannot be compared | `item_key="main"`, no `known_function` | rejected: `post_result` returns `False` and prints why |
| **warning**: a descriptive field is malformed | `known_address="FUN_00401000"` | accepted; listed in the hypothesis's `schema_warnings` |

Setting **`XBIN_SCHEMA_MODE=warn`** on the orchestrator accepts erroneous results too and
lists the errors in `schema_errors`. This is a migration aid for tools not yet converted.
The default is `strict`.

Plugins can run the same check locally, for example in their own tests:

```python
xbin.check_result("signature_matching", 0x401000, {"known_function": "memcpy"})  # -> []
xbin.canonical_address("0x00401000")                                           # -> "0x401000"
```

A category not listed below has **no standard**. Anything is accepted, and the whole
payload is the claim. That is how a new kind of analysis starts; once two tools share
it, add it to `standards.py`.

## The categories

### `function_boundary`: where does this function start and end?

| Field | Type | |
|---|---|---|
| `end` | address | Exclusive end address. **Claim.** |
| `size` | integer | Size in bytes. |
| `name_hint` | string | The tool's own name for the function. Not compared. |
| `explanation` | string | Markdown. |

Give `end`, `size` or both. The missing one is filled in, and if both are given they
must agree.

**Claim:** `end`. Tools that agree on where a function ends agree, whatever they call it.

```json
{"end": "0x401045", "size": 69, "name_hint": "main"}
```

### `cfg_generation`: what is this function's control-flow graph?

One graph **per function**, keyed by its entry address.

| Field | Type | |
|---|---|---|
| `nodes` | list, required | Basic blocks: `{"id": <block address>, "size"?: int}`. Must include the entry block. |
| `edges` | list | Transfers: `{"source", "target": <block address>, "type"?: jump \| fallthrough \| call \| return \| other}`. |
| `explanation` | string | Markdown. |

Block addresses are canonicalized like item keys. Nodes and edges are sorted.

**Claim:** the control flow. That means the blocks reachable from the entry and their
`(source, target)` pairs, with straight-line chains merged (A's only successor is B and
B's only predecessor is A). Tools differ on whether a call ends a block and on whether
unreachable padding is listed, and neither is a difference in control flow. Sizes, edge
types and order are not compared.

```json
{"nodes": [{"id": "0x401000", "size": 12}, {"id": "0x40100c", "size": 7}],
 "edges": [{"source": "0x401000", "target": "0x40100c", "type": "fallthrough"}]}
```

### `signature_matching`: which known function is this?

| Field | Type | |
|---|---|---|
| `known_function` | string, required | Name of the known function. **Claim.** |
| `library` | string | Library or signature set the name comes from. |
| `known_address` | address | Its address in the reference it was matched against. |
| `explanation` | string | Markdown. |

**Claim:** `known_function`.

```json
{"known_function": "memcpy", "library": "newlib", "known_address": "0x8001a40"}
```

### `symbol_matching`: what is this function's symbol name?

The fields are the same as `signature_matching`. **Claim:** `known_function`.

### `equation_recovery`: what does this function compute?

| Field | Type | |
|---|---|---|
| `model` | model | The mathematical model, as data. **Claim when given.** See below. |
| `programs` | list | Executable forms of the model: `[{language, source, entry, fidelity, notes}]`. `fidelity` is `exact` (reproduces the binary, e.g. float32 and memory semantics) or `approximate` (e.g. a float64 Modelica model an engineer can simulate against a plant). Evidence. |
| `validation` | object | How the model was checked: status, per-split counts, error bounds. Evidence. |
| `recovered_expression` | string | The recovered expression, or a readable rendering of `model`. A number is accepted and turned into a string. **Claim when there is no model.** |
| `expression_format` | string | Its notation: `smt2`, `sympy`, `python`, `c`, `julia` or `text`. |
| `explanation` | string | Markdown. The claim when there is neither a model nor an expression. |

Give at least one of `model`, `recovered_expression` and `explanation`.

A model is data, not code: real functions keep state, branch, call each other
and write memory, which no closed-form expression captures. So the model says
*what* is computed (interface, domain, structure) and `programs` say *how*,
runnably. Several programs can describe one model: an exact one to check it
against the binary, an approximate one to reason and simulate with.

**Claim:** the model, else the expression, else the explanation. A tool that
recovers a full model should post it, with `recovered_expression` as its
rendering: then two tools that recover the same model agree however they
print it, and the readable form still reaches every reader.

A **model** is `{kind, inputs, outputs, ...}`:

* `kind` names its shape, e.g. `piecewise` (guarded pieces, each with its own
  expression), `guarded_function` (paths with guards, results and memory
  writes) or `state_transition` (a step function over registers and memory).
* `inputs` and `outputs` are non-empty lists of signals `{name, type,
  location?}`; `type` is one of `float32`, `float64`, `int8`..`int64`,
  `uint8`..`uint64` and `bool`; `location` says where the signal lives in the
  binary's ABI (e.g. `register:d0+4`).
* Every other key is kind-specific and compared as a whole. Keep it portable:
  host paths in a model are flagged with a warning.

```json
{"recovered_expression": "x * 9 / 5 + 32", "expression_format": "python",
 "explanation": "Celsius to Fahrenheit."}
```

```json
{"model": {"kind": "piecewise",
           "inputs": [{"name": "x0", "type": "float32", "location": "register:s0"},
                      {"name": "x1", "type": "float32", "location": "register:s1"}],
           "outputs": [{"name": "y0", "type": "float32", "location": "register:s0"}],
           "pieces": [{"guard": {"input_bounds": [[-16.4, 16.2], [-8.9, 8.8]]},
                       "expression": "x0 - x1"}]},
 "recovered_expression": "y0 = x0 - x1", "expression_format": "sympy",
 "programs": [{"language": "julia", "entry": "evaluate", "fidelity": "exact", "source": "..."},
              {"language": "modelica", "entry": "Pkg.error_value", "fidelity": "approximate", "source": "..."}],
 "validation": {"status": "validated", "final": {"passed": 132, "failed": 0}}}
```

## Which binary a result is about

Plugins never say which binary a result belongs to, and the result format has no field
for it. The platform attaches it:

- **Upload:** the binary is identified by the **sha256 of its bytes**, recorded under
  `GET /api/v1/binaries`, made current, and announced with `NEW_BINARY` as `binary_id`.
  The record also says what kind of binary it is (`format`, `arch`, `bits`, `endian`)
  and which analyses were requested (`requested`; empty: everything that applies).
- **SDK:** sends the id of the binary its worker is handling with every result. That's
  the binary of the work it was dispatched (`RUN`), or, for a result posted in reaction to an
  update, the binary of the item that changed. Plugins don't change.
- **Orchestrator:** records it on the item (`binary_id`).
  - The board holds **one binary's answer per item**: a result about a different
    binary replaces the old item rather than competing with claims about other code.
  - A result from a pre-binary-identity SDK is attributed to the current upload.

## Reading results

Producers write the standard; consumers should read **only** the standard, so they keep
working as tools are added, swapped or removed. The per-function view is exactly that:

| From | Call |
|---|---|
| REST | `GET /api/v1/functions[?binary_id=…]` (default: the current binary) |
| a plugin | `xbin.functions()` (default: the binary the worker is handling) |
| a script | `client.functions()` in libxbin, as typed `FunctionView` / `Function` records |

The view has one record per function address, joining every known category's answer
for that function:

```json
{"view_version": 1, "format_version": 1,
 "binary": {"id": "7c631f…", "filename": "a.out", "size": 15952, "uploaded_at": "…"},
 "functions": [
   {"address": "0x1100",
    "findings": {
      "function_boundary": {
        "status": "RESOLVED",
        "best":         {"id": "…", "claim": {"end": "0x1136", "size": 54, "name_hint": "…"},
                         "score": 0.9, "confidence": 1.0, "producers": ["…"],
                         "verified_by": [], "rejected_by": []},
        "alternatives": [{"claim": {"end": "0x1139", "size": 57}, "…": "…"}]},
      "cfg_generation": {"…": "…"}}}]}
```

- **Standard fields only:** each `claim` holds just the category's standard fields. A
  tool's extra fields never reach consumers; they stay on the raw blackboard for
  debugging and display.
- **Tool names are only attribution:** they appear as `producers`, and verifier names as
  `verified_by` / `rejected_by`. Never as structure.
- **Broken results are left out:** results that break the format (accepted under
  `XBIN_SCHEMA_MODE=warn`) are not in the view.
- **Free-form categories are not in the view.**
- **`best` is the highest-scoring claim.** `status` is `CONFLICTED` when it and the
  runner-up are within the conflict margin.

`xbin-report` (in libxbin) is the reference downstream application. It is built on this
view alone, and a test enforces that.

```
xbin-report                      # table for the current binary
xbin-report --disputed           # only functions the tools disagree on
xbin-report --json > a.json      # export the view; --load a.json reports it offline
```

**Is it finished?** The view is live: results arrive while tools run and refine.
`GET /api/v1/plan` (libxbin: `client.wait_for_plan()`, or `job.wait()` after
`client.analyze(...)`) says when the binary's plan is complete, which categories
were planned and which no installed tool could serve (`unserved`), so a consumer
can tell "no tool found anything" from "not done yet".

If a consumer needs something the view does not carry, the standard is missing it. Add
it to `standards.py`; don't route around the view.

## Changing a standard

The standard is a contract between every tool in a category, so change it deliberately:

1. **Edit `standards.py`:** fields, claim and checks.
2. **Bump `FORMAT_VERSION` if existing results stop conforming.**
3. **Update every plugin posting to the category.**
4. **Update this page and the libxbin bindings** (`src/libxbin/`), as for any
   `result_data` change.

`tests/test_standards.py` covers the format.

How a result *reads* (headline, details, LLM prompt) is separate. Plugins declare that in
`[display.<category>]` in their manifest; see [the SDK reference](sdk_reference.md).

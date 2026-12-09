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
| `recovered_expression` | string | The recovered expression. A number is accepted and turned into a string. **Claim.** |
| `expression_format` | string | Its notation: `smt2`, `sympy`, `python`, `c` or `text`. |
| `explanation` | string | Markdown. The claim when there is no expression. |

Give `recovered_expression`, `explanation` or both.

**Claim:** the expression, or the explanation when there is no expression.

```json
{"recovered_expression": "x * 9 / 5 + 32", "expression_format": "python",
 "explanation": "Celsius to Fahrenheit."}
```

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

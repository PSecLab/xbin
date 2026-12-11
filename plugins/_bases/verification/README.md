# `xbin-verification` — what the verifier plugins share

Verifiers check other tools' results against the **original bytes**; they never
produce results of their own and never change scores. This bundle is the base
image they build on and the helpers they share. The contract they follow
(receipts, identity, the verify phase, the ranking rule) is in
[`docs/verification.md`](../../../docs/verification.md).

```bash
plugins/_bases/verification/build.sh           # -> xbin-verification:latest
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/function_boundary/boundary_validator plugins/indirect_branch/target_validator
```

The image is `python:3.11-slim` with capstone 5, unicorn 2, pyelftools and
pytest. There is no analyzer, compiler, decompiler or solver in it.

| Module | What it gives a verifier |
|---|---|
| `vimage.py` | `Image.open(elf)` / `Image.raw(regions)`. Reads link-time virtual addresses exactly. `UnknownRead` covers anything without a unique mapping, a segment's zero-filled tail is zero, and x86-64/AArch64 `RELATIVE` relocations are applied at base 0. Also gives permissions, sections, symbols and the `context()` recorded in receipts. |
| `vdecode.py` | `Decoder(image).decode(va)`: capstone with operands normalized for analysis. Each operand is parent register plus width, or base/index/scale/disp with access size. The full read/write register sets are kept, and `notrack`/`bnd` prefixes are folded. Modes: x86-64, x86, ARM, Thumb. |
| `vfia.py` | Function Interface Analysis (x86-64 System V). A bounded abstract interpreter that tracks `RA0`/`SP0` identity tokens, a byte-granular stack, flags and guards, joins per program point, a declared call summary, frame-escape tracking, tail-transfer detection and per-instruction ownership basis. |
| `vexec.py` | `Runner(image)`: unicorn with every loaded segment at its original address, a private stack, TLS (stack canary) and mapped sentinel return addresses. `run()` starts each case from a fresh copy of memory. It stops after a chosen transfer, at stop addresses, on leaving a region, or on a fault, and records reads and interventions. |
| `vtable.py` | Jump-table slices. It builds a local graph from the function entry and finds the bound (compare-and-branch or mask) and the argument the index derives from. Each admitted index runs through the original instructions, twice with different fillings of the free roots. |
| `vreceipt.py` | `receipt()` / `abstain()`, `Budget`, `Clock`, `Unsupported(reason_code)`. |
| `vrank.py` | The initial ranking rule (`rank()`) and `RuleRanker`, the mixin every ranker plugin uses with its own check allowlist. |
| `vcheck.py` | `open_binary()` (cached per binary), `Neighbourhood` (competing items of a category) and `LocalTask`, which stands in for `xbin.VerificationTask` in plugin-local tests and offline runs. |
| `velf.py` | `ElfFacts`: exact ELF metadata the loader reads -- undefined dynamic symbols with version, library, GOT slots and PLT stub; exports from both symbol tables; header, dynamic-section, note and `.comment` facts. |
| `vnames.py` | `check_name()` and the `NameValidator` mixin shared by the symbol- and signature-matching verifiers (aliases count; a signature mismatch is only conditional). |

Supported today: x86-64 ELF for the interface analysis and the table slices.
On any other format or ISA these verifiers `ABSTAIN` with `UNSUPPORTED_FORMAT`
or `UNSUPPORTED_ISA`; they never fall back to a weaker check presented as the
same one.

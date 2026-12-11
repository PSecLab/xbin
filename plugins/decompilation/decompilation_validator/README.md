# `decompilation_validator` — decompilation dispatcher

Runs on the verification base image (`plugins/_bases/verification`).

Decompilation verifier: a dispatcher over what the decompiler actually
published. Decompilers are black boxes; nothing here parses, lifts, repairs
or compiles their text.

The dispatch, per candidate (receipts are payload-scoped: they concern this
exact source text and language):

1. **Executable export bound to this source** (``programs`` whose
   ``source_sha256`` is this text's digest, in a runtime the verifier has):
   none of the installed decompilers publishes one. A runnable program
   *not* bound to this text -- e.g. a BIND Julia export recovered from the
   same function -- certifies nothing about it: ``EXPORT_NOT_BOUND_TO_SOURCE``.
2. **Complete C with known declarations and an enabled compiler**: the
   optional C path is disabled (``XBIN_DECOMPILATION_COMPILE`` unset), and a
   ``c`` label does not make pseudocode compilable: ``C_PATH_DISABLED``.
3. **Public source-bound claims** (``claims``: ``{property, expected, case,
   source_binding}`` with ``property`` one of the five generic schemas):
   a claim without a ``source_binding`` (an exporter field or reviewed span
   tied to this digest) is an unconfirmed interpretation and is never
   tested as the source's prediction: ``UNBOUND_SOURCE_CLAIM``. A bound
   claim needs the original executed through BIND/FastDyn, which is not
   exposed: ``ORIGINAL_REPLAY_UNAVAILABLE``.
4. **Text only**: ``decompilation.semantics`` ABSTAIN
   ``NO_EXECUTABLE_REPRESENTATION``. The text is kept; agreement with a
   model or another decompiler does not fill the gap.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/decompilation/decompilation_validator
```

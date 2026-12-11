"""Decompilation verifier: a dispatcher over what the decompiler actually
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
"""
import hashlib
import os

import xbin

from vreceipt import Clock, abstain

CATEGORY = "decompilation"
VERSION = "1"
CHECK = "decompilation.semantics"
PROP = "the decompiled source behaves as the original function"
CLAIM_PROPERTIES = {"return_value_for_case", "output_bytes_for_case", "state_projection_for_case",
                    "required_event_for_case", "forbidden_event_for_case"}


def check_source(entry, candidates, compile_enabled=False):
    clock = Clock()
    out = []
    for hid, data in candidates:
        data = data or {}
        text = data.get("source") or ""
        lang = str(data.get("language") or "c").lower()
        digest = hashlib.sha256(text.encode()).hexdigest()
        common = dict(scope="payload", locator={"source_sha256": digest, "language": lang},
                      inputs={"entry": entry, "source_sha256": digest, "language": lang})
        progs = data.get("programs") or []
        bound = [p for p in progs if p.get("source_sha256") == digest]
        unbound = [p for p in progs if p.get("source_sha256") != digest]
        claims = [c for c in (data.get("claims") or []) if isinstance(c, dict)]
        diag = {"lines": text.count("\n") + 1 if text else 0, "programs_bound": len(bound),
                "programs_unbound": len(unbound), "claims": len(claims)}
        if unbound:
            out.append((hid, "ABSTAIN", abstain(
                "decompilation.export_binding", VERSION, "an executable export represents this source",
                "EXPORT_NOT_BOUND_TO_SOURCE", f"{len(unbound)} program(s) name no relation to this text's digest; "
                "a program recovered from the same function says nothing about the decompiler's text",
                method="metadata_exact", **common)))
        for c in claims:
            prop = c.get("property")
            loc = dict(common["locator"], claim=prop)
            if prop not in CLAIM_PROPERTIES:
                code, why = "UNSUPPORTED_CLAIM_PROPERTY", f"`{prop}` is not one of the generic claim schemas"
            elif not c.get("source_binding"):
                code, why = ("UNBOUND_SOURCE_CLAIM", "the claim has no source binding (exporter field or reviewed "
                             "span of this digest): an unconfirmed interpretation, kept for review only")
            else:
                code, why = "ORIGINAL_REPLAY_UNAVAILABLE", ("the claim is bound, but executing the original is not "
                                                            "exposed by the installed BIND/FastDyn integration")
            out.append((hid, "ABSTAIN", abstain(
                "decompilation.claim", VERSION, "the source-bound claim holds on the original", code, why,
                method="execution", scope="payload", locator=loc, inputs=common["inputs"],
                witness={"claim": {k: c.get(k) for k in ("property", "expected", "case", "source_binding")}})))
        if bound:
            code, why = ("CANDIDATE_RUNTIME_UNAVAILABLE", "a program is bound to this source, but no runtime "
                         "adapter for it is registered")
        elif lang == "c" and compile_enabled:
            code, why = ("DECLARATIONS_INCOMPLETE", "the C path needs complete declarations, globals and callee "
                         "implementations, which the payload does not provide; nothing is guessed or repaired")
        elif lang == "c":
            code, why = ("NO_EXECUTABLE_REPRESENTATION", "text only: no executable export bound to this source, "
                         "and the optional C path is disabled (pseudocode labelled `c` is not compilable C)")
        else:
            code, why = "NO_EXECUTABLE_REPRESENTATION", f"text only ({lang}): no executable export bound to it"
        out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, code, why, method="execution", coverage=diag,
                                            **common)))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


@xbin.plugin(name="decompilation_validator", category=CATEGORY, display_name="Decompilation Validator",
             description="Dispatches on what a decompiler published: executable export, compilable C, "
                         "source-bound claims or text only; abstains with the missing capability.",
             is_validator=True)
class DecompilationValidator:
    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        try:
            entry = int(str(task.item_key), 16)
        except ValueError:
            entry = task.item_key
        for hid, verdict, r in check_source(entry, [(h["id"], h.get("data")) for h in hyps],
                                            compile_enabled=os.environ.get("XBIN_DECOMPILATION_COMPILE") == "1"):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

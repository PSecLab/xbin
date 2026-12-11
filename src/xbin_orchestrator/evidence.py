"""Verification evidence: what a verifier's stamp says, and how it is identified.

Generic and tool-agnostic: nothing here knows how a check works, only what its
receipt must state so the board can attach it safely, deduplicate it, keep it
from outliving what it checked, and show consumers what was actually tested.

**Receipts.** A stamp's ``evidence`` string may carry a versioned JSON receipt
(``schema_version`` 1)::

    {"schema_version": 1, "check_id": "...", "check_version": "1",
     "scope": {"kind": "claim" | "subclaim" | "payload" | "field" | "artifact", ...},
     "property": "<the proposition checked>",
     "method": "<how: bytes, static, execution, ...>",
     "effect": "support" | "contradiction" | "diagnostic" | "none",
     "summary": "<one human sentence>", "reason_code": "<MACHINE_REASON>",
     "assumptions": [...], "dependencies": [...], "provenance": {...},
     "coverage": {...}, "witness": {...} | null, "cost": {...},
     "inputs_digest": "<digest of reference/corpus/config used>"}

Anything else in ``evidence`` (plain text, JSON without ``schema_version``) is
*legacy* evidence: kept and shown, never counted as current evidence.

**Identity.** A check is identified by binary, analysis context, category,
item, hypothesis, scope, payload digest, check id/version, inputs digest and
verifier. The same identity with the same verdict is a duplicate (no new
stamp, no new vote); with a different verdict it is recorded as an
inconsistency of the verifier, never as two independent results.

**Verdict versus effect.** ``PASS`` / ``FAIL`` / ``ABSTAIN`` say whether the
named obligation held; ``effect`` says what that means for the hypothesis's
canonical claim. A ``FAIL`` about one producer's payload field is not a
contradiction of the shared claim; a ``PASS`` of a preflight (schema, decoding,
compilation) supports nothing semantic.
"""
import hashlib
import json

RECEIPT_VERSION = 1
VERDICTS = ("PASS", "FAIL", "ABSTAIN")
EFFECTS = ("support", "contradiction", "diagnostic", "none")
SCOPE_KINDS = ("claim", "subclaim", "payload", "field", "artifact")
# Methods with no semantic weight: they establish applicability, not truth.
PREFLIGHT_METHODS = ("preflight", "schema", "format", "build")
# Trace origins (section "execution" receipts): only natural/snapshot replay
# observations speak for what the original program does when it runs.
ORIGINS = ("natural", "snapshot_replay", "synthetic_entry", "forced", "static")
_REQUIRED = ("check_id", "check_version", "property", "method", "effect", "summary", "reason_code")


def _canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def digest(value):
    """sha256 hex of a JSON value in canonical form."""
    return hashlib.sha256(_canon(value).encode()).hexdigest()


def payload_digest(data):
    """The identity of one exact (normalized) producer payload."""
    return digest(data)[:24]


def context_id(binary):
    """Fingerprint of how a binary's bytes are interpreted: its identity plus
    format, architecture, bitness, endianness and the address convention
    (link-time virtual addresses). Two analyses of the same bytes under a
    different interpretation get different contexts."""
    if not binary:
        return ""
    fields = {k: binary.get(k) for k in ("id", "format", "arch", "bits", "endian")}
    fields["addresses"] = binary.get("addresses") or "link-time-va"
    fields["load_base"] = binary.get("load_base")
    return digest(fields)[:24]


def parse_receipt(evidence):
    """``(receipt, problems)``. ``receipt`` is the normalized receipt when
    ``evidence`` is a recognized versioned receipt, else None (legacy or no
    evidence). ``problems`` lists what is wrong with a receipt that claims a
    known version but is malformed; such a stamp is rejected."""
    if isinstance(evidence, dict):
        obj = evidence
    else:
        text = (evidence or "").strip()
        if not text.startswith("{"):
            return None, []
        try:
            obj = json.loads(text)
        except ValueError:
            return None, []
    if not isinstance(obj, dict) or "schema_version" not in obj:
        return None, []
    if obj.get("schema_version") != RECEIPT_VERSION:
        return None, [f"unknown receipt schema_version {obj.get('schema_version')!r} (this board reads {RECEIPT_VERSION})"]
    problems = [f"receipt needs `{k}`" for k in _REQUIRED if not str(obj.get(k) or "").strip()]
    if obj.get("effect") not in EFFECTS:
        problems.append(f"receipt `effect` must be one of {', '.join(EFFECTS)}")
    scope = obj.get("scope")
    if not isinstance(scope, dict) or scope.get("kind") not in SCOPE_KINDS:
        problems.append(f"receipt `scope.kind` must be one of {', '.join(SCOPE_KINDS)}")
    if problems:
        return None, problems
    receipt = dict(obj)
    for name in ("assumptions", "dependencies"):
        value = receipt.get(name)
        receipt[name] = list(value) if isinstance(value, (list, tuple)) else []
    for name in ("provenance", "coverage", "cost"):
        if not isinstance(receipt.get(name), dict):
            receipt[name] = {}
    return receipt, []


def subject_problems(receipt, *, category, item_key, hypothesis_id, binary_id):
    """A receipt that names a subject must name this one."""
    subject = receipt.get("subject") if isinstance(receipt.get("subject"), dict) else {}
    expected = {"category": category, "item_key": item_key, "hypothesis_id": hypothesis_id, "binary_id": binary_id}
    return [f"receipt subject {k} {subject[k]!r} is not {v!r}"
            for k, v in expected.items() if subject.get(k) and v and str(subject[k]) != str(v)]


def check_identity(*, binary_id, context_id, category, item_key, hypothesis_id, payload_digest, receipt, verifier):
    """The identity of a check: what makes two stamps the same result."""
    return digest({
        "binary": binary_id, "context": context_id, "category": category, "item": item_key,
        "hypothesis": hypothesis_id, "payload": payload_digest or "",
        "scope": receipt.get("scope"), "check": receipt.get("check_id"),
        "version": str(receipt.get("check_version")), "property": receipt.get("property"),
        "inputs": receipt.get("inputs_digest") or "", "verifier": verifier,
    })[:24]


def is_current(stamp):
    """Counts as current evidence: identity-bound, a recognized receipt, not
    stale and not an inconsistent duplicate."""
    return bool(stamp.get("receipt") and stamp.get("binary_id") and not stamp.get("legacy")
                and not stamp.get("stale") and not stamp.get("inconsistent"))


def addresses_claim(stamp):
    """Is this stamp about the hypothesis's canonical claim (as opposed to one
    payload's field, an artifact, or a diagnostic)?"""
    receipt = stamp.get("receipt") or {}
    return (receipt.get("scope") or {}).get("kind") in ("claim", "subclaim")


def is_preflight(stamp):
    return ((stamp.get("receipt") or {}).get("method") or "") in PREFLIGHT_METHODS


def contradicts_claim(stamp):
    """A usable contradiction of the canonical claim: current, FAIL, effect
    contradiction, claim scope, not preflight, and unconditional (no
    ``conditional`` marker in its receipt)."""
    receipt = stamp.get("receipt") or {}
    return (is_current(stamp) and stamp.get("verdict") == "FAIL" and receipt.get("effect") == "contradiction"
            and addresses_claim(stamp) and not is_preflight(stamp) and not receipt.get("conditional"))


def supports_claim(stamp):
    receipt = stamp.get("receipt") or {}
    return (is_current(stamp) and stamp.get("verdict") == "PASS" and receipt.get("effect") == "support"
            and addresses_claim(stamp) and not is_preflight(stamp))


_UNAVAILABLE_PREFIXES = ("UNSUPPORTED", "UNAVAILABLE", "MISSING", "NO_", "NOT_APPLICABLE")


def _check_row(stamp):
    receipt = stamp.get("receipt") or {}
    row = {
        "verifier": stamp.get("verifier_name"),
        "verdict": stamp.get("verdict"),
        "legacy": bool(stamp.get("legacy")),
        "stale": bool(stamp.get("stale")),
        "payload": stamp.get("payload_digest") or None,
    }
    if stamp.get("inconsistent"):
        row["inconsistent"] = True
    if not receipt:
        row["summary"] = stamp.get("evidence") or ""
        return row
    row.update({
        "check_id": receipt.get("check_id"),
        "check_version": str(receipt.get("check_version")),
        "property": receipt.get("property"),
        "scope": receipt.get("scope"),
        "method": receipt.get("method"),
        "effect": receipt.get("effect"),
        "summary": receipt.get("summary"),
        "reason_code": receipt.get("reason_code"),
        "assumptions": receipt.get("assumptions") or [],
        "conditional": bool(receipt.get("conditional")),
        "origin": (receipt.get("provenance") or {}).get("execution_mode") or receipt.get("origin"),
        "witness": receipt.get("witness") is not None or bool(receipt.get("witness_ref")),
        "coverage": receipt.get("coverage") or {},
    })
    return row


def verification(hyp, stamps):
    """What has been checked about one hypothesis, for consumers.

    ``state``: ``absent`` (no checks), ``unavailable`` (only abstentions for
    missing support), ``partial`` (some obligations decided, some not),
    ``complete`` (every check decided its obligation), ``stale`` (only checks
    whose inputs have since changed), ``legacy`` (only identity-free stamps).
    ``supported`` / ``contradicted`` list the claim properties with usable
    support or contradiction; ``conflicts`` the properties with both.
    ``score`` and ``RESOLVED`` are rankings, not this."""
    on_it = [s for s in stamps if s.get("target_id") == hyp.get("id")]
    rows = [_check_row(s) for s in on_it]
    counts = {"pass": 0, "fail": 0, "abstain": 0, "legacy": 0, "stale": 0}
    for s in on_it:
        counts[s.get("verdict", "ABSTAIN").lower()] = counts.get(s.get("verdict", "ABSTAIN").lower(), 0) + 1
        counts["legacy"] += bool(s.get("legacy"))
        counts["stale"] += bool(s.get("stale"))
    current = [s for s in on_it if is_current(s)]
    supported = sorted({(s["receipt"].get("property")) for s in current if supports_claim(s)})
    contradicted = sorted({(s["receipt"].get("property")) for s in current if contradicts_claim(s)})
    if not on_it:
        state = "absent"
    elif not current:
        state = "stale" if counts["stale"] else "legacy"
    else:
        decided = [s for s in current if s.get("verdict") in ("PASS", "FAIL")]
        abstained = [s for s in current if s.get("verdict") == "ABSTAIN"]
        if not decided:
            unavailable = all(str((s["receipt"].get("reason_code") or "")).upper().startswith(_UNAVAILABLE_PREFIXES)
                              for s in abstained)
            state = "unavailable" if unavailable else "partial"
        else:
            state = "partial" if abstained else "complete"
    payload_failures = sorted({s["receipt"].get("property") for s in current
                               if s.get("verdict") == "FAIL" and not addresses_claim(s)})
    return {
        "state": state,
        "supported": supported,
        "contradicted": contradicted,
        "conflicts": sorted(set(supported) & set(contradicted)),
        "payload_failures": payload_failures,
        "counts": counts,
        "checks": rows,
    }


def failing_checks(hyp, stamps, limit=5):
    """The usable contradictions of a hypothesis's claim, for a refinement
    request: what failed and where its witness is."""
    out = []
    for s in stamps:
        if s.get("target_id") == hyp.get("id") and contradicts_claim(s):
            receipt = s["receipt"]
            out.append({"check_id": receipt.get("check_id"), "property": receipt.get("property"),
                        "summary": receipt.get("summary"), "verifier": s.get("verifier_name"),
                        "stamp_id": s.get("stamp_id"),
                        "witness": receipt.get("witness") if receipt.get("witness") is not None
                        else receipt.get("witness_ref")})
            if len(out) >= limit:
                break
    return out

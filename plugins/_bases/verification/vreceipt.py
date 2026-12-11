"""Receipts, budgets and experiment identity for verifier plugins.

A receipt states the proposition a check tested, how, what it meant for the
claim, under which assumptions, and the witness that lets anyone reproduce it
(docs/verification.md#receipts). These helpers only build that record; the
orchestrator validates and stores it.
"""
import hashlib
import json
import time
from dataclasses import dataclass

RECEIPT_VERSION = 1


class BudgetExceeded(Exception):
    pass


class Unsupported(Exception):
    """A method cannot run here: missing adapter, ISA, mapping or data. Its
    ``reason_code`` names what is missing."""

    def __init__(self, reason_code, message):
        super().__init__(message)
        self.reason_code = reason_code


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def hexs(value, width=None):
    """Exact machine values travel as hex strings (JSON numbers lose 64-bit
    integers)."""
    if value is None:
        return None
    return f"{value:#x}" if width is None else f"{value & ((1 << width) - 1):#0{2 + width // 4}x}"


@dataclass
class Budget:
    """A task-local allowance. ``debit`` raises BudgetExceeded."""
    deadline: float
    instruction_left: int = 2_000
    state_left: int = 128
    execution_left: int = 32
    output_bytes_left: int = 65_536

    @classmethod
    def for_check(cls, seconds, task_deadline=None, **limits):
        deadline = time.monotonic() + max(0.0, seconds)
        if task_deadline is not None:
            deadline = min(deadline, task_deadline)
        return cls(deadline=deadline, **limits)

    def expired(self):
        return time.monotonic() >= self.deadline

    def debit(self, kind, amount=1):
        if time.monotonic() >= self.deadline:
            raise BudgetExceeded("wall-time deadline")
        field = {"instruction": "instruction_left", "state": "state_left", "execution": "execution_left",
                 "output_bytes": "output_bytes_left"}.get(kind)
        if field is None or not isinstance(amount, int) or amount < 0:
            raise ValueError("invalid budget debit")
        left = getattr(self, field)
        if amount > left:
            raise BudgetExceeded(kind)
        setattr(self, field, left - amount)


def receipt(check_id, version, prop, method, effect, summary, reason_code, *, scope="claim", locator=None,
            assumptions=(), dependencies=(), provenance=None, coverage=None, witness=None, cost=None,
            conditional=False, inputs=None, origin=None):
    """A receipt dict ready for ``task.submit``."""
    out = {
        "schema_version": RECEIPT_VERSION,
        "check_id": check_id,
        "check_version": str(version),
        "scope": dict({"kind": scope}, **(locator or {})),
        "property": prop,
        "method": method,
        "effect": effect,
        "summary": summary,
        "reason_code": reason_code,
        "assumptions": list(assumptions),
        "dependencies": list(dependencies),
        "provenance": dict(provenance or {}),
        "coverage": dict(coverage or {}),
        "witness": witness,
        "cost": dict(cost or {}),
        "conditional": bool(conditional),
    }
    if origin:
        out["provenance"]["execution_mode"] = origin
    if inputs is not None:
        out["inputs_digest"] = digest(inputs)[:24]
    return out


def abstain(check_id, version, prop, reason_code, summary, **kw):
    kw.setdefault("method", "diagnostic")
    method = kw.pop("method")
    return receipt(check_id, version, prop, method, "none", summary, reason_code, **kw)


class Clock:
    """Wall time of one check, for the receipt's ``cost``."""

    def __init__(self):
        self.t0 = time.monotonic()

    def cost(self, stop_reason="completed", **extra):
        return dict({"elapsed_ms": int((time.monotonic() - self.t0) * 1000), "stop_reason": stop_reason}, **extra)

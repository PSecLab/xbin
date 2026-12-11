"""The harness every verifier plugin shares: the original binary opened once
per binary id, the neighbourhood of competing results, and ``LocalTask`` --
an in-process stand-in for ``xbin.VerificationTask`` that collects receipts,
for plugin-local tests and offline demonstrations.
"""
import threading
import time

from vimage import Image

_LOCK = threading.Lock()
_IMAGES = {}            # binary_id -> (Image, Decoder|None, Runner|None, error)


def open_binary(binary_id, path):
    """``(image, decoder, runner, problem)`` for a binary, cached. ``decoder``
    or ``runner`` is None where the ISA has no adapter; ``problem`` names why."""
    with _LOCK:
        hit = _IMAGES.get(binary_id)
        if hit is not None:
            return hit
    out = _open(path)
    with _LOCK:
        if len(_IMAGES) > 4:
            _IMAGES.pop(next(iter(_IMAGES)))
        _IMAGES[binary_id] = out
    return out


def _open(path):
    if not path:
        return None, None, None, ("BINARY_UNAVAILABLE", "the original binary is not readable by this verifier")
    try:
        img = Image.open(path)
    except Exception as e:                      # not an ELF, truncated, ...
        return None, None, None, ("UNSUPPORTED_FORMAT", f"cannot read the binary as ELF: {e}")
    return attach(img)


def attach(img):
    dec = run = None
    problem = None
    try:
        from vdecode import Decoder
        dec = Decoder(img)
    except Exception as e:
        problem = ("UNSUPPORTED_ISA", f"no instruction adapter for {img.arch}: {e}")
    try:
        from vexec import Runner
        run = Runner(img)
    except Exception as e:
        problem = problem or ("UNSUPPORTED_ISA", f"no execution adapter for {img.arch}: {e}")
    return img, dec, run, problem


class Neighbourhood:
    """Other items of a category for the current binary (``{key: item}``),
    re-read at most every ``ttl`` seconds."""

    def __init__(self, ttl=20.0):
        self.ttl = ttl
        self._cache = {}

    def items(self, worker, category, binary_id):
        hit = self._cache.get((category, binary_id))
        if hit and time.monotonic() - hit[0] < self.ttl:
            return hit[1]
        board = worker.get_analysis(category) or {}
        items = {k: v for k, v in (board.get("results") or {}).items()
                 if not binary_id or not v.get("binary_id") or v.get("binary_id") == binary_id}
        self._cache[(category, binary_id)] = (time.monotonic(), items)
        return items


class LocalTask:
    """``xbin.VerificationTask`` without an orchestrator: the same fields and
    ``submit``, recording ``(hypothesis_id, verdict, receipt, payload_digest)``."""

    def __init__(self, category, item_key, hypotheses, binary_path=None, check_seconds=5.0, budget_seconds=60.0,
                 profile="best_effort", binary_id="local", context_id="local"):
        self.category = category
        self.item_key = item_key
        self.binary_id = binary_id
        self.context_id = context_id
        self.revision = 1
        self.hypotheses = []
        for i, h in enumerate(hypotheses):
            h = dict(h)
            h.setdefault("id", f"h{i}")
            h.setdefault("payloads", {"": {"data": h.get("data"), "producers": [h.get("backend", f"tool{i}")]}})
            self.hypotheses.append(h)
        self.stamps = []
        self.deadline = time.monotonic() + budget_seconds
        self.check_seconds = check_seconds
        self.max_candidates = 8
        self.profile = {"profile": profile, "check_seconds": check_seconds, "budget_seconds": budget_seconds}
        self._path = binary_path
        self.submissions = []

    @property
    def binary_path(self):
        return self._path

    def time_left(self):
        return max(0.0, self.deadline - time.monotonic())

    def expired(self):
        return time.monotonic() >= self.deadline

    def payloads(self, hyp):
        return [(d, p.get("data"), p.get("producers") or []) for d, p in (hyp.get("payloads") or {}).items()]

    def submit(self, hypothesis_id, verdict, receipt, payload_digest=None, confidence=None):
        self.submissions.append((hypothesis_id, verdict, receipt, payload_digest))
        return True

    # test conveniences ----------------------------------------------------
    def verdicts(self, check_id=None):
        """``{hypothesis_id: [(verdict, effect, reason_code, conditional)]}``."""
        out = {}
        for hid, verdict, r, _ in self.submissions:
            if check_id and r.get("check_id") != check_id:
                continue
            out.setdefault(hid, []).append((verdict, r.get("effect"), r.get("reason_code"), r.get("conditional")))
        return out

    def as_item(self, scores=None):
        """The item as a ranker reads it, from what was submitted."""
        stamps = [{"target_id": hid, "verdict": v, "receipt": r, "binary_id": self.binary_id,
                   "context_id": self.context_id, "verifier_name": "local", "payload_digest": d}
                  for hid, v, r, d in self.submissions]
        hyps = [dict(h, base_score=(scores or {}).get(h["id"], h.get("base_score", 0.5)),
                     score=(scores or {}).get(h["id"], h.get("base_score", 0.5))) for h in self.hypotheses]
        return {"hypotheses": hyps, "verifications": stamps, "binary_id": self.binary_id,
                "context_id": self.context_id, "revision": self.revision}


def submit_all(task, hyps, verdict, receipt, payload_digest=None):
    for h in hyps:
        task.submit(h["id"], verdict, receipt, payload_digest=payload_digest)

import os
import uuid
import time
import copy
import grpc
import json
import queue
import redis
import requests
import threading
import signal
import sys
import traceback
from dataclasses import dataclass
from typing import Callable, Optional, Dict, Any, List

# Immediate feedback on module load
print("[*] xbin SDK loading...")

try:
    from xbin_orchestrator import orchestrator_pb2
    from xbin_orchestrator import orchestrator_pb2_grpc
except Exception as e:
    print(f"[*] Local stub fallback (Error: {e})")
    import sys
    # Add both the parent and the specific directory to path to satisfy gRPC's flat imports
    target_dir = os.path.join(os.path.dirname(__file__), "..", "xbin_orchestrator")
    sys.path.append(os.path.abspath(target_dir))
    import orchestrator_pb2
    import orchestrator_pb2_grpc

try:
    from xbin_orchestrator import standards as _standards
except ImportError:
    import standards as _standards

RECEIPT_VERSION = 1


def _env_float(name, default):
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return float(default)


class VerificationTask:
    """One item's competing hypotheses, frozen when the check was scheduled.

    Everything a verifier needs to check them without asking "what is current
    now?" when it finishes: the binary and analysis context, the item revision,
    every hypothesis with every distinct producer payload (``payloads``:
    digest -> data), and the stamps already on the item. ``submit`` attaches a
    receipt to exactly one hypothesis (and payload) under that identity; the
    orchestrator rejects it as stale if the item has since moved to another
    binary or context, or the payload is gone.

    ``deadline`` is a ``time.monotonic()`` instant: the verifier's budget for
    this binary (``XBIN_VERIFY_BUDGET_S``) shared by all its tasks.
    ``check_seconds`` is the per-experiment allowance."""

    def __init__(self, worker, category, item_key, state, binary, deadline, profile):
        self._worker = worker
        self.category = category
        self.item_key = item_key
        self.binary = binary or {}
        self.binary_id = state.get("binary_id") or self.binary.get("id") or ""
        self.context_id = state.get("context_id") or self.binary.get("context_id") or ""
        self.revision = state.get("revision", 0)
        self.status = state.get("status")
        self.hypotheses = copy.deepcopy(state.get("hypotheses") or [])
        for h in self.hypotheses:
            if not h.get("payloads"):
                h["payloads"] = {"": {"data": h.get("data"), "producers": h.get("producers") or [h.get("backend")]}}
        self.stamps = copy.deepcopy(state.get("verifications") or [])
        self.deadline = deadline
        self.profile = profile
        self.check_seconds = profile.get("check_seconds", 5.0)
        self.max_candidates = int(profile.get("max_candidates", 3))
        self.submitted = {"PASS": 0, "FAIL": 0, "ABSTAIN": 0, "stale": 0, "duplicate": 0, "rejected": 0}

    @property
    def binary_path(self):
        return self._worker.binary_path(self.binary_id)

    def time_left(self):
        return max(0.0, self.deadline - time.monotonic())

    def expired(self):
        return time.monotonic() >= self.deadline

    def payloads(self, hyp):
        """``[(digest, data, producers)]`` of one hypothesis, selected first."""
        sel = hyp.get("selected_payload")
        items = sorted((hyp.get("payloads") or {}).items(), key=lambda kv: (kv[0] != sel, kv[0]))
        return [(d, p.get("data"), p.get("producers") or []) for d, p in items]

    def submit(self, hypothesis_id, verdict, receipt, payload_digest=None, confidence=None):
        """Attach ``receipt`` (a dict; see the orchestrator's evidence module)
        to ``hypothesis_id``. ``payload_digest`` names the exact payload when
        the check examined payload fields rather than the shared claim."""
        receipt = dict(receipt)
        receipt.setdefault("schema_version", RECEIPT_VERSION)
        receipt["subject"] = {"binary_id": self.binary_id, "analysis_context_id": self.context_id,
                              "category": self.category, "item_key": self.item_key,
                              "hypothesis_id": hypothesis_id, "payload_digest": payload_digest or None,
                              "item_revision": self.revision}
        resp = self._worker._submit(target_id=hypothesis_id, verdict=verdict, confidence=confidence,
                                    evidence=json.dumps(receipt, default=str), item_key=self.item_key,
                                    category=self.category, binary_id=self.binary_id,
                                    context_id=self.context_id, payload_digest=payload_digest or "")
        if resp is None:
            self.submitted["rejected"] += 1
            return False
        if resp.stale:
            self.submitted["stale"] += 1
        elif resp.duplicate:
            self.submitted["duplicate"] += 1
        elif resp.accepted:
            self.submitted[verdict] = self.submitted.get(verdict, 0) + 1
        else:
            self.submitted["rejected"] += 1
        return bool(resp.accepted)


@dataclass
class Match:
    symbol: str
    confidence: float

@dataclass
class TaskContext:
    address: int
    raw_bytes: bytes

class Worker:
    def __init__(self, name: str, category: str, version: str, is_validator: bool = False, is_ranker: bool = False,
                 display_name: str = "", description: str = ""):
        self.name = name
        self.category = category
        self.version = version
        self.is_validator = is_validator
        self.is_ranker = is_ranker
        # Human-friendly label + blurb shown in the dashboard. display_name falls
        # back to the technical backend name when not set.
        self.display_name = display_name or name
        self.description = description
        self.worker_id = f"{name}-{uuid.uuid4().hex[:8]}"
        
        self.on_binary_handler = None
        self.on_update_handler = None
        self.on_refine_handler = None
        self.on_verify_handler = None
        self.binary_id = ""           # sha256 of the binary being handled (from NEW_BINARY)
        self.context_id = ""          # its analysis context (from the event being handled)
        self._binaries = {}           # binary id -> record (REST /api/v1/binaries)
        # Verification: tasks frozen at scheduling, run on a bounded queue by
        # one background thread, deduplicated by their candidate fingerprint.
        self.verify_profile = {
            "profile": os.getenv("XBIN_VERIFY_PROFILE", "best_effort"),
            "budget_seconds": _env_float("XBIN_VERIFY_BUDGET_S", 60),
            "check_seconds": _env_float("XBIN_VERIFY_CHECK_S", 5),
            "max_candidates": int(_env_float("XBIN_VERIFY_MAX_CANDIDATES", 3)),
            "solver": os.getenv("XBIN_VERIFY_SOLVER", "0") in ("1", "true", "yes"),
        }
        self._tasks = queue.Queue(maxsize=int(_env_float("XBIN_VERIFY_QUEUE", 4096)))
        self._task_seen = set()
        self._task_lock = threading.Lock()
        self._task_thread = None
        self._deadlines = {}          # binary id -> monotonic deadline of its budget
        self._coverage = {}           # binary id -> counts for the drain report
        
        self.orchestrator_addr = os.getenv("XBIN_ORCHESTRATOR", "localhost:50051")
        self.redis_host = os.getenv("REDIS_HOST", "localhost")
        rest_port = os.getenv("XBIN_REST_PORT", "8000")
        self.rest_url = f"http://{self.orchestrator_addr.split(':')[0]}:{rest_port}"
        
        type_str = "[VALIDATOR]" if is_validator else "[RANKER]" if is_ranker else ""
        print(f"[*] Initializing Worker: {self.name} ({self.category}) {type_str}")
        
        try:
            self._channel = grpc.insecure_channel(self.orchestrator_addr)
            self._stub = orchestrator_pb2_grpc.OrchestratorServiceStub(self._channel)
            self._redis = redis.Redis(host=self.redis_host, port=6379, decode_responses=True)
            self._is_running = True
            
            signal.signal(signal.SIGTERM, self._handle_exit)
            signal.signal(signal.SIGINT, self._handle_exit)
        except Exception as e:
            print(f"[ERROR] Worker initialization failed: {e}")
            traceback.print_exc()

    def _handle_exit(self, signum, frame):
        print(f"[*] Shutdown signal {signum} received. Exiting...")
        self._is_running = False
        try:
            self._stub.Heartbeat(orchestrator_pb2.HeartbeatRequest(
                worker_id=self.worker_id, status_message="SHUTDOWN"
            ))
        except: pass
        sys.exit(0)

    def _heartbeat_loop(self):
        while self._is_running:
            try:
                self._stub.Heartbeat(orchestrator_pb2.HeartbeatRequest(
                    worker_id=self.worker_id, status_message="Online & Ready"
                ))
            except: pass
            time.sleep(5)

    def register(self):
        print(f"[*] Connecting to {self.orchestrator_addr}...")
        try:
            resp = self._stub.RegisterWorker(orchestrator_pb2.RegisterRequest(
                worker_id=self.worker_id, backend_name=self.name,
                analysis_type=self.category, is_validator=self.is_validator,
                is_ranker=self.is_ranker, display_name=self.display_name,
                description=self.description
            ))
            if resp.success:
                print(f"[+] READY: Registered with ID {self.worker_id}")
                threading.Thread(target=self._heartbeat_loop, daemon=True).start()
                return True
        except Exception as e:
            print(f"[ERROR] Connection failed: {e}")
            return False

    def post_result(self, item_key: Any, data: Any, confidence: float, category: Optional[str] = None) -> bool:
        # `category` defaults to the worker's own category, but a worker may post
        # to a different blackboard -- a tool that answers two questions at once
        # can contribute to both without registering twice.
        target_cat = category or self.category
        if isinstance(item_key, int) and not isinstance(item_key, bool):
            item_key = hex(item_key)      # known categories key by address
        try:
            resp = self._stub.PostResult(orchestrator_pb2.PostResultRequest(
                analysis_type=target_cat, item_key=str(item_key),
                result_data=json.dumps(data), confidence=confidence, backend_name=self.name,
                binary_id=self.binary_id or "",
            ))
        except Exception as e:
            print(f"[ERROR] Post failed for {item_key}: {e}")
            return False
        if not resp.accepted:
            print(f"[ERROR] Result for {target_cat}/{item_key} rejected: {resp.error_message}")
            return False
        print(f"[>] Result posted for {item_key} in {target_cat} (Conf: {confidence})")
        return True

    def _submit(self, target_id, verdict, confidence=None, evidence=None, item_key=None, category=None,
                binary_id=None, context_id=None, payload_digest=None):
        """SubmitVerification; returns the response (None if it could not be sent)."""
        target_cat = category or self.category
        target_item = item_key or getattr(self, "_current_item_key", None)
        if not target_item:
            print("[ERROR] Verification requires item_key (explicit or from event context).")
            return None
        if isinstance(evidence, (dict, list)):
            evidence = json.dumps(evidence, default=str)
        req_kwargs = {
            "analysis_type": target_cat,
            "item_key": str(target_item),
            "target_id": target_id,
            "verdict": verdict,
            "evidence": evidence or "",
            "backend_name": self.name,
            "verifier_version": self.version,
            # The identity of what was checked: the event's binary and context
            # unless the caller froze its own (a VerificationTask does).
            "binary_id": binary_id if binary_id is not None else (self.binary_id or ""),
            "context_id": context_id if context_id is not None else (self.context_id or ""),
            "payload_digest": payload_digest or "",
        }
        if confidence is not None:
            req_kwargs["confidence"] = float(confidence)
        try:
            resp = self._stub.SubmitVerification(orchestrator_pb2.SubmitVerificationRequest(**req_kwargs))
        except Exception as e:
            print(f"[ERROR] Verification failed for {target_item}: {e}")
            return None
        if resp.accepted:
            if not resp.duplicate:
                print(f"[V] Verification ({verdict}) posted for {target_item} -> {target_id}")
        else:
            print(f"[ERROR] Verification rejected for {target_item}: {resp.error_message}")
        return resp

    def submit_verification(self, target_id: str, verdict: str, confidence: Optional[float] = None,
                            evidence: Optional[Any] = None, item_key: Optional[str] = None,
                            category: Optional[str] = None, binary_id: Optional[str] = None,
                            context_id: Optional[str] = None, payload_digest: Optional[str] = None):
        """Attach an immutable verification stamp to a target hypothesis.
        ``evidence`` may be a receipt dict (serialized here). True if accepted
        (including an exact duplicate of a stamp already recorded)."""
        resp = self._submit(target_id, verdict, confidence, evidence, item_key, category,
                            binary_id, context_id, payload_digest)
        return bool(resp is not None and resp.accepted)

    def update_rank(self, item_key: str, target_id: str, new_score: float, *, binary_id: Optional[str] = None,
                    context_id: Optional[str] = None, expected_revision: Optional[int] = None,
                    selected_payload: Optional[str] = None, basis: Optional[Any] = None) -> bool:
        """For rankers: set a hypothesis's score (and optionally which of its
        payloads the standard view serves). Pass the ``binary_id`` and item
        ``expected_revision`` the computation read: a rank computed from an
        older revision is rejected as stale (returns False) instead of
        overwriting newer state."""
        kwargs = dict(analysis_type=self.category, item_key=str(item_key), target_hypothesis_id=target_id,
                      new_score=new_score, backend_name=self.name,
                      binary_id=binary_id if binary_id is not None else (self.binary_id or ""),
                      context_id=context_id or "", selected_payload=selected_payload or "",
                      basis=json.dumps(basis, default=str) if isinstance(basis, (dict, list)) else (basis or ""))
        if expected_revision is not None:
            kwargs["expected_revision"] = int(expected_revision)
        try:
            resp = self._stub.UpdateRank(orchestrator_pb2.UpdateRankRequest(**kwargs))
        except Exception as e:
            print(f"[ERROR] Rank update failed for {item_key}: {e}")
            return False
        if resp.accepted:
            print(f"[R] Rank updated for {item_key} (ID: {target_id}) -> {new_score}")
        else:
            print(f"[R] Rank update for {item_key} not applied: {resp.error_message}")
        return bool(resp.accepted)

    def binary_record(self, binary_id: Optional[str] = None) -> Dict[str, Any]:
        """The orchestrator's record of a binary (format, arch, bits, endian,
        filename, context_id, ...); ``{}`` if unknown."""
        binary_id = binary_id or self.binary_id
        if not binary_id:
            return {}
        if binary_id not in self._binaries:
            try:
                resp = requests.get(f"{self.rest_url}/api/v1/binaries", timeout=5)
                for b in (resp.json() or {}).get("binaries") or []:
                    self._binaries[b["id"]] = b
            except Exception:
                return {}
        return self._binaries.get(binary_id) or {}

    def binary_path(self, binary_id: Optional[str] = None) -> Optional[str]:
        """Where a binary's bytes are inside a worker container."""
        record = self.binary_record(binary_id)
        return f"{os.getenv('XBIN_UPLOAD_MOUNT', '/app/uploads')}/{record['filename']}" if record.get("filename") else None

    # ---------------------------------------------------------- verification --
    def _deadline(self, binary_id):
        with self._task_lock:
            if binary_id not in self._deadlines:
                self._deadlines[binary_id] = time.monotonic() + self.verify_profile["budget_seconds"]
            return self._deadlines[binary_id]

    def _count(self, binary_id, field, n=1):
        with self._task_lock:
            c = self._coverage.setdefault(binary_id, {})
            c[field] = c.get(field, 0) + n

    def schedule_verification(self, item_key, state=None) -> bool:
        """Freeze an item and queue it for ``on_verify``. Skips an item whose
        candidates (hypotheses and payloads) were already scheduled."""
        if state is None:
            state = self.get_analysis(self.category, item_key)
        if not isinstance(state, dict) or not state.get("hypotheses"):
            return False
        binary_id = state.get("binary_id") or self.binary_id
        fingerprint = (binary_id, state.get("context_id", ""), str(item_key), state.get("dep_epoch", 0), tuple(sorted(
            (h.get("id"), tuple(sorted((h.get("payloads") or {"": 0}).keys()))) for h in state["hypotheses"])))
        with self._task_lock:
            if fingerprint in self._task_seen:
                return False
            self._task_seen.add(fingerprint)
        task = VerificationTask(self, self.category, str(item_key), state, self.binary_record(binary_id),
                                self._deadline(binary_id), self.verify_profile)
        try:
            self._tasks.put_nowait(task)
        except queue.Full:
            self._count(binary_id, "deferred")
            with self._task_lock:
                self._task_seen.discard(fingerprint)
            return False
        self._count(binary_id, "scheduled")
        self._ensure_task_thread()
        return True

    def _ensure_task_thread(self):
        with self._task_lock:
            if self._task_thread is None or not self._task_thread.is_alive():
                self._task_thread = threading.Thread(target=self._task_loop, daemon=True)
                self._task_thread.start()

    def _task_loop(self):
        while True:
            task = self._tasks.get()
            try:
                if task.expired():
                    self._count(task.binary_id, "deferred")
                    continue
                try:
                    self.on_verify_handler(task)
                    self._count(task.binary_id, "checked")
                except Exception as e:
                    # A checker crash is the verifier's failure, not the
                    # artifact's: abstain on what this task was to decide and
                    # carry on with the next one.
                    traceback.print_exc()
                    self._count(task.binary_id, "errors")
                    for h in task.hypotheses:
                        task.submit(h["id"], "ABSTAIN", {
                            "check_id": "verifier_task", "check_version": "1",
                            "scope": {"kind": "claim"}, "property": "task_completed",
                            "method": "diagnostic", "effect": "diagnostic",
                            "summary": f"verifier error: {type(e).__name__}: {e}"[:300],
                            "reason_code": "CHECKER_ERROR"})
                for verdict, n in task.submitted.items():
                    if n:
                        self._count(task.binary_id, f"stamps_{verdict.lower()}", n)
            finally:
                self._tasks.task_done()

    def _drain(self, event):
        """A ``verify`` RUN: schedule every item of this category for the
        binary, wait for the queue (bounded by the budget), report how far
        verification got."""
        binary_id = event.get("binary_id") or ""
        mode = "verify"
        self.report_work(binary_id, "running", mode)
        try:
            board = (self.get_analysis(self.category) or {}).get("results") or {}
            for item_key, state in sorted(board.items()):
                if binary_id and state.get("binary_id") not in (binary_id, None, ""):
                    continue
                self.schedule_verification(item_key, state)
            deadline = self._deadline(binary_id)
            while self._tasks.unfinished_tasks and time.monotonic() < deadline + 5:
                time.sleep(0.1)
            coverage = dict(self._coverage.get(binary_id) or {})
            if self._tasks.unfinished_tasks:
                coverage["unfinished"] = self._tasks.unfinished_tasks
            partial = coverage.get("deferred") or coverage.get("errors") or coverage.get("unfinished") \
                or coverage.get("stamps_abstain")
            outcome = "partial" if partial else "complete"
            if self.verify_profile["profile"] == "preflight":
                coverage["preflight_only"] = True
            self.report_work(binary_id, "done", mode, "", outcome=outcome, coverage=coverage)
        except Exception as e:
            traceback.print_exc()
            self.report_work(binary_id, "failed", mode, f"{type(e).__name__}: {e}", outcome="failed")

    def functions(self, binary_id: Optional[str] = None):
        url = f"{self.rest_url}/api/v1/functions"
        binary_id = binary_id or self.binary_id
        try:
            resp = requests.get(url, params={"binary_id": binary_id} if binary_id else None, timeout=10)
            return resp.json() if resp.ok else None
        except Exception:
            return None

    def get_analysis(self, category: str, item_key: Optional[str] = None):
        url = f"{self.rest_url}/api/v1/blackboard/{category}"
        if item_key: url += f"/{item_key}"
        try:
            resp = requests.get(url, timeout=5)
            return resp.json()
        except: return None

    def report_work(self, binary_id: str, state: str, mode: str = "analyze", detail: str = "",
                    outcome: str = "", coverage: Optional[Dict[str, Any]] = None) -> bool:
        """Tell the orchestrator how dispatched work is going: ``running``,
        ``done`` or ``failed``. The SDK does this around every RUN it handles.
        A ``verify`` run also reports its ``outcome`` and ``coverage``."""
        try:
            return self._stub.ReportWork(orchestrator_pb2.WorkReport(
                worker_id=self.worker_id, backend_name=self.name, analysis_type=self.category,
                binary_id=binary_id or "", state=state, mode=mode, detail=detail or "",
                outcome=outcome or "", coverage=json.dumps(coverage) if coverage else "")).accepted
        except Exception as e:
            print(f"[ERROR] Work report ({state}) failed: {e}")
            return False

    def _review(self):
        """A verifier or ranker that joins late sees what is already on its
        category's board, as if each result had just been posted."""
        board = (self.get_analysis(self.category) or {}).get("results") or {}
        for item_key, state in sorted(board.items()):
            if self.binary_id and state.get("binary_id") not in (self.binary_id, None, ""):
                continue
            if self.on_verify_handler:
                self.schedule_verification(item_key, state)
                continue
            for hyp in state.get("hypotheses") or []:
                self._current_item_key = item_key
                try:
                    self.on_update_handler(self.category, item_key, hyp, state["hypotheses"][0])
                finally:
                    self._current_item_key = None

    def handle_run(self, event: Dict[str, Any]):
        """Do the work a RUN event dispatches to this worker, reporting
        progress. ``mode`` is ``analyze`` (``on_new_binary``), ``refine``
        (``on_refine`` with the items to re-examine) or ``review``."""
        mode = event.get("mode") or "analyze"
        binary_id = event.get("binary_id") or ""
        # Results posted from now on are about this binary (until the next
        # one): post_result attaches its id.
        self.binary_id = binary_id
        self.context_id = event.get("context_id") or ""
        if mode == "verify":
            if not self.on_verify_handler:
                # An event-driven verifier: it checks as results arrive.
                self.report_work(binary_id, "done", mode, "unsupported", outcome="event_driven")
                return
            threading.Thread(target=self._drain, args=(event,), daemon=True).start()
            return
        handler = {"analyze": self.on_binary_handler, "refine": self.on_refine_handler,
                   "review": (self.on_update_handler or self.on_verify_handler) and self._review}.get(mode)
        if handler is None:
            self.report_work(binary_id, "done", mode, "unsupported")
            return
        print(f"[*] Run ({mode}, round {event.get('round', 0)}): {event.get('filename')}")
        self.report_work(binary_id, "running", mode)
        try:
            if mode == "analyze":
                handler(event["path"], event.get("requested") or [])
            elif mode == "refine":
                handler(event["path"], event.get("items") or [])
            else:
                handler()
        except Exception as e:
            traceback.print_exc()
            self.report_work(binary_id, "failed", mode, f"{type(e).__name__}: {e}")
            return
        self.report_work(binary_id, "done", mode)

    def run(self):
        print(f"[*] xbin Worker {self.name} starting event loop...")
        # Subscribe before registering: the orchestrator may dispatch work the
        # moment this worker registers, and pub/sub keeps nothing for late
        # subscribers.
        pubsub = self._redis.pubsub()
        pubsub.subscribe("xbin:events")
        pubsub.get_message(timeout=5)               # the subscription is confirmed
        if not self.register():
            print("[CRITICAL] Could not register. Stopping.")
            return
        print(f"[*] Subscribed to global blackboard stream.")
        me = f"{self.category}/{self.name}"
        try:
            for message in pubsub.listen():
                if not self._is_running: break
                if message["type"] == "message":
                    event = json.loads(message["data"])

                    # NEW_BINARY only announces an upload: the orchestrator
                    # plans the run and dispatches each worker's part as RUN.
                    if event["type"] == "RUN" and event.get("target") == me:
                        self.handle_run(event)

                    elif event["type"] == "BLACKBOARD_UPDATE" and self.on_verify_handler:
                        # New candidate or payload in this category: freeze the
                        # item now and queue it. Stamps and ranks carry no new
                        # candidate, so they schedule nothing.
                        if event.get("analysis_type") == self.category and (event.get("recheck") or (
                                event.get("new_hypothesis") and not event.get("is_rank_update")
                                and not event.get("is_verification"))):
                            self.schedule_verification(event["item_key"])

                    elif event["type"] == "BLACKBOARD_UPDATE" and self.on_update_handler:
                        self._current_item_key = event["item_key"]
                        # A result posted in reaction to an item is about that
                        # item's binary (and its analysis context).
                        outer_binary, outer_context = self.binary_id, self.context_id
                        self.binary_id = event.get("binary_id") or outer_binary
                        self.context_id = event.get("context_id") or outer_context
                        try:
                            self.on_update_handler(
                                event["analysis_type"], 
                                event["item_key"], 
                                event.get("new_hypothesis"), 
                                event.get("top_hypothesis")
                            )
                        finally:
                            self._current_item_key = None
                            self.binary_id, self.context_id = outer_binary, outer_context
        except Exception as e:
            print(f"[CRITICAL] Event loop crash: {e}")
            traceback.print_exc()

_current_worker: Optional[Worker] = None


# ---------------------------------------------------------------------------
# The fleet's shared LLM. The orchestrator runs one OpenAI-compatible gateway
# and sets XBIN_LLM_URL / XBIN_LLM_MODEL / XBIN_LLM_API_KEY in every worker, so
# a plugin needs no endpoint, model or credential of its own.
# ---------------------------------------------------------------------------

class LLMError(RuntimeError):
    """The shared LLM could not answer (gateway unreachable, upstream down,
    timeout, malformed reply). Catch it: an LLM step should degrade, not crash
    the worker's event loop."""


def llm_config() -> Dict[str, str]:
    """``{"url", "model", "api_key"}`` for plugins that use their own client
    library (e.g. any OpenAI-compatible SDK: ``base_url=url, api_key=api_key``).
    ``api_key`` is a caller tag for usage accounting, not a secret."""
    orch = os.getenv("XBIN_ORCHESTRATOR", "localhost:50051").split(":")[0]
    name = _current_worker.name if _current_worker else "script"
    return {
        "url": os.getenv("XBIN_LLM_URL") or f"http://{orch}:{os.getenv('XBIN_REST_PORT', '8000')}/api/v1/llm/v1",
        "model": os.getenv("XBIN_LLM_MODEL") or "default",
        "api_key": os.getenv("XBIN_LLM_API_KEY") or f"xbin-{name}",
    }


def llm(prompt: Optional[str] = None, *, system: Optional[str] = None,
        messages: Optional[list] = None, model: Optional[str] = None,
        max_tokens: int = 512, temperature: float = 0.0, timeout: float = 600,
        **params) -> str:
    """Ask the fleet's shared LLM and return the reply text.

    Pass ``prompt`` (and optionally ``system``), or a full OpenAI-style
    ``messages`` list. ``temperature`` defaults to 0 so the same input tends to
    give the same hypothesis. Extra keyword arguments go into the request body.
    Raises ``LLMError`` on any failure."""
    if messages is None:
        if prompt is None:
            raise ValueError("llm() needs a prompt or messages")
        messages = ([{"role": "system", "content": system}] if system else []) + \
                   [{"role": "user", "content": prompt}]
    cfg = llm_config()
    body = {"model": model or cfg["model"], "messages": messages, "max_tokens": max_tokens,
            "temperature": temperature, "stream": False, **params}
    try:
        resp = requests.post(f"{cfg['url']}/chat/completions", json=body, timeout=timeout,
                             headers={"Authorization": f"Bearer {cfg['api_key']}"})
    except requests.RequestException as e:
        raise LLMError(f"LLM gateway unreachable at {cfg['url']}: {e}") from e
    if resp.status_code >= 400:
        try:
            detail = resp.json()["error"]["message"]
        except Exception:
            detail = resp.text[:300]
        raise LLMError(f"LLM request failed ({resp.status_code}): {detail}")
    try:
        return resp.json()["choices"][0]["message"]["content"]
    except Exception as e:
        raise LLMError(f"malformed LLM reply: {resp.text[:300]}") from e


def plugin(name: str, category: str, version: str = "1.0", is_validator: bool = False, is_ranker: bool = False,
           display_name: str = "", description: str = ""):
    global _current_worker
    _current_worker = Worker(name, category, version, is_validator, is_ranker, display_name, description)
    def decorator(cls):
        try:
            instance = cls()
            if hasattr(instance, 'on_new_binary'): _current_worker.on_binary_handler = instance.on_new_binary
            if hasattr(instance, 'on_update'): _current_worker.on_update_handler = instance.on_update
            if hasattr(instance, 'on_refine'): _current_worker.on_refine_handler = instance.on_refine
            if hasattr(instance, 'on_verify'): _current_worker.on_verify_handler = instance.on_verify
            print(f"[+] Plugin decorated: {cls.__name__}")
        except Exception as e:
            print(f"[ERROR] Failed to instantiate plugin class: {e}")
            traceback.print_exc()
        return cls
    return decorator

def start_worker():
    if _current_worker:
        try:
            _current_worker.run()
        except Exception as e:
            print(f"[CRITICAL] Worker failed: {e}")
            traceback.print_exc()
    else:
        print("[ERROR] No plugin defined. Use @xbin.plugin.")

def post_result(item_key: Any, data: Any, confidence: float, category: Optional[str] = None) -> bool:
    """Post a hypothesis. ``item_key`` may be an int address. Returns False if
    it was not accepted -- in a known category, because ``data`` breaks the
    category's standard format (see ``check_result``); the reason is printed."""
    if _current_worker:
        return _current_worker.post_result(item_key, data, confidence, category)
    print("[ERROR] No active worker. Call @xbin.plugin first.")
    return False

def functions(binary_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Everything the blackboard knows about each function of a binary, in the
    standard format only (docs/result_formats.md#reading-results): ``{"binary",
    "functions": [{"address", "findings": {category: {...}}}]}``. Defaults to
    the binary this worker is handling. None if the orchestrator is unreachable.
    Build on this rather than on ``get_analysis``: it names no tool and carries
    no tool-specific fields, so it keeps working as tools come and go."""
    if _current_worker:
        return _current_worker.functions(binary_id)
    print("[ERROR] No active worker. Call @xbin.plugin first.")
    return None

def canonical_address(value) -> Optional[str]:
    """The standard spelling of an address (``0x401000``), or None."""
    return _standards.canonical_address(value)

def check_result(category: str, item_key: Any, data: Any) -> list:
    """What the orchestrator would object to in this result: a list of
    problems, empty when it meets the category's standard format (or the
    category has none). Useful in a plugin's own tests."""
    return _standards.normalize(category, item_key, data)[2]

def submit_verification(target_id: str, verdict: str, confidence: Optional[float] = None,
                        evidence: Optional[Any] = None, item_key: Optional[str] = None,
                        category: Optional[str] = None, binary_id: Optional[str] = None,
                        context_id: Optional[str] = None, payload_digest: Optional[str] = None):
    """Attach a stamp. Inside an event handler the event's binary and context
    are attached; a background check should use its ``VerificationTask``
    (``task.submit``), which carries the identity frozen at scheduling."""
    if _current_worker:
        return _current_worker.submit_verification(target_id, verdict, confidence, evidence, item_key, category,
                                                   binary_id, context_id, payload_digest)
    else:
        print("[ERROR] No active worker. Call @xbin.plugin first.")
        return False

def update_rank(item_key: str, target_id: str, new_score: float, **guards) -> bool:
    """Set a score (rankers only). ``guards``: ``binary_id``, ``context_id``,
    ``expected_revision``, ``selected_payload``, ``basis`` -- see
    ``Worker.update_rank``."""
    if _current_worker:
        return _current_worker.update_rank(item_key, target_id, new_score, **guards)
    else:
        print("[ERROR] No active worker. Call @xbin.plugin first.")
        return False

def binary_path(binary_id: Optional[str] = None) -> Optional[str]:
    """Path of a binary's bytes inside the worker (default: the one being handled)."""
    return _current_worker.binary_path(binary_id) if _current_worker else None

def analysis_context(binary_id: Optional[str] = None) -> Dict[str, Any]:
    """The immutable facts a check is bound to: the binary record (format,
    arch, bits, endian, filename) and its ``context_id``."""
    return dict(_current_worker.binary_record(binary_id)) if _current_worker else {}

def get_analysis(category: str, item_key: Optional[str] = None):
    if _current_worker:
        return _current_worker.get_analysis(category, item_key)
    else:
        print("[ERROR] No active worker. Call @xbin.plugin first.")
        return None

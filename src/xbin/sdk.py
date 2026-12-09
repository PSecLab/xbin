import os
import uuid
import time
import grpc
import json
import redis
import requests
import threading
import signal
import sys
import traceback
from dataclasses import dataclass
from typing import Callable, Optional, Dict, Any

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
        self.binary_id = ""           # sha256 of the binary being handled (from NEW_BINARY)
        
        self.orchestrator_addr = os.getenv("XBIN_ORCHESTRATOR", "localhost:50051")
        self.redis_host = os.getenv("REDIS_HOST", "localhost")
        self.rest_url = f"http://{self.orchestrator_addr.split(':')[0]}:8000"
        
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

    def submit_verification(self, target_id: str, verdict: str, confidence: Optional[float] = None,
                            evidence: Optional[str] = None, item_key: Optional[str] = None,
                            category: Optional[str] = None):
        """Attach an immutable verification stamp to a target hypothesis."""
        target_cat = category or self.category
        target_item = item_key or getattr(self, "_current_item_key", None)
        if not target_item:
            print("[ERROR] Verification requires item_key (explicit or from event context).")
            return False

        req_kwargs = {
            "analysis_type": target_cat,
            "item_key": target_item,
            "target_id": target_id,
            "verdict": verdict,
            "evidence": evidence or "",
            "backend_name": self.name,
            "verifier_version": self.version,
        }
        if confidence is not None:
            req_kwargs["confidence"] = float(confidence)

        try:
            resp = self._stub.SubmitVerification(orchestrator_pb2.SubmitVerificationRequest(**req_kwargs))
            if resp.accepted:
                print(f"[V] Verification ({verdict}) posted for {target_item} -> {target_id}")
                return True
            else:
                print(f"[ERROR] Verification rejected for {target_item}: {resp.error_message}")
                return False
        except Exception as e:
            print(f"[ERROR] Verification failed for {target_item}: {e}")
            return False

    def update_rank(self, item_key: str, target_id: str, new_score: float):
        """Specifically for Rankers: Update the score of a hypothesis."""
        try:
            self._stub.UpdateRank(orchestrator_pb2.UpdateRankRequest(
                analysis_type=self.category, item_key=item_key,
                target_hypothesis_id=target_id, new_score=new_score,
                backend_name=self.name
            ))
            print(f"[R] Rank updated for {item_key} (ID: {target_id}) -> {new_score}")
        except Exception as e:
            print(f"[ERROR] Rank update failed for {item_key}: {e}")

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

    def report_work(self, binary_id: str, state: str, mode: str = "analyze", detail: str = "") -> bool:
        """Tell the orchestrator how dispatched work is going: ``running``,
        ``done`` or ``failed``. The SDK does this around every RUN it handles."""
        try:
            return self._stub.ReportWork(orchestrator_pb2.WorkReport(
                worker_id=self.worker_id, backend_name=self.name, analysis_type=self.category,
                binary_id=binary_id or "", state=state, mode=mode, detail=detail or "")).accepted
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
        handler = {"analyze": self.on_binary_handler, "refine": self.on_refine_handler,
                   "review": self.on_update_handler and self._review}.get(mode)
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

                    elif event["type"] == "BLACKBOARD_UPDATE" and self.on_update_handler:
                        self._current_item_key = event["item_key"]
                        # A result posted in reaction to an item is about that
                        # item's binary.
                        outer_binary = self.binary_id
                        self.binary_id = event.get("binary_id") or outer_binary
                        try:
                            self.on_update_handler(
                                event["analysis_type"], 
                                event["item_key"], 
                                event.get("new_hypothesis"), 
                                event.get("top_hypothesis")
                            )
                        finally:
                            self._current_item_key = None
                            self.binary_id = outer_binary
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
        "url": os.getenv("XBIN_LLM_URL") or f"http://{orch}:8000/api/v1/llm/v1",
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
                        evidence: Optional[str] = None, item_key: Optional[str] = None,
                        category: Optional[str] = None):
    if _current_worker:
        return _current_worker.submit_verification(target_id, verdict, confidence, evidence, item_key, category)
    else:
        print("[ERROR] No active worker. Call @xbin.plugin first.")
        return False

def update_rank(item_key: str, target_id: str, new_score: float):
    if _current_worker:
        _current_worker.update_rank(item_key, target_id, new_score)
    else:
        print("[ERROR] No active worker. Call @xbin.plugin first.")

def get_analysis(category: str, item_key: Optional[str] = None):
    if _current_worker:
        return _current_worker.get_analysis(category, item_key)
    else:
        print("[ERROR] No active worker. Call @xbin.plugin first.")
        return None

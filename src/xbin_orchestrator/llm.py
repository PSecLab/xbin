"""The fleet's shared LLM: one endpoint every plugin uses, set up for them.

Plugins used to each hard-code an LLM URL and model into their images and left
the operator to install and start a model server by hand. Instead the
orchestrator owns it:

* **One gateway.** ``/api/v1/llm/v1/...`` is an OpenAI-compatible pass-through to
  a single upstream server. Any client that speaks that API (the ``openai``
  package, a plain HTTP call, ``xbin.llm()``) works by pointing its base URL at
  it. The gateway fills in the fleet's default model when a request names none,
  holds the upstream credential so no image carries one, caps how many requests
  reach the upstream at once (queueing the rest instead of swamping one GPU),
  and keeps per-plugin usage.
* **Zero setup.** With no upstream configured the orchestrator manages a local
  server itself: on the first start of a plugin that declares ``[llm]`` it
  adopts one already listening on the default port, or starts one in a
  container, and downloads the model if it is missing -- the same way it brings
  up Redis.
* **No per-plugin wiring.** Every worker gets ``XBIN_LLM_URL`` /
  ``XBIN_LLM_MODEL`` / ``XBIN_LLM_API_KEY``. A plugin whose tool reads its own
  variable names maps them in its manifest (``[llm] env = {...}``) rather than
  hard-coding an endpoint.

Operator configuration (all optional):

=========================== ================================================
``XBIN_LLM_UPSTREAM``       OpenAI-compatible base URL (``.../v1``) of an
                            existing server -- local or hosted. Unset: managed.
``XBIN_LLM_MODEL``          fleet default model
``XBIN_LLM_API_KEY``        credential sent upstream; never given to workers
``XBIN_LLM_MAX_CONCURRENCY`` requests in flight upstream at once (default 4)
``XBIN_LLM_TIMEOUT``        seconds per upstream request (default 600)
``XBIN_LLM_AUTOSTART``      ``0`` to never start a server automatically
``XBIN_LLM_IMAGE``          image for the managed server
``XBIN_LLM_GPU``            ``auto`` (default), ``1`` or ``0``
=========================== ================================================

``OLLAMA_URL`` / ``OLLAMA_MODEL`` are honoured as fallbacks for deployments
configured before these names existed.
"""
import asyncio
import json
import os
import subprocess
import threading
import time
from dataclasses import dataclass

import requests
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

GATEWAY_PREFIX = "/api/v1/llm/v1"
MANAGED_CONTAINER = "xbin-llm"
MANAGED_PORT = 11434
DEFAULT_MODEL = "qwen2.5-coder:7b"
# Caller tokens are "xbin-<backend>": not secrets, just attribution for usage.
CALLER_PREFIX = "xbin-"


@dataclass
class LLMConfig:
    upstream: str                 # OpenAI-compatible base URL, ending in /v1
    model: str
    api_key: str = ""
    managed: bool = True          # no upstream configured: xbin runs/adopts a local server
    autostart: bool = True
    max_concurrency: int = 4
    timeout: float = 600.0
    image: str = "ollama/ollama"
    gpu: str = "auto"
    # Inside a container (docker compose), 127.0.0.1 is the orchestrator's own
    # loopback, not the host the managed server would publish on.
    in_container: bool = False

    @property
    def native_root(self):
        """The managed server's own API root (its OpenAI surface lives at /v1)."""
        return self.upstream[:-3] if self.upstream.endswith("/v1") else self.upstream


def _legacy_upstream(env):
    url = (env.get("OLLAMA_URL") or "").strip().rstrip("/")
    return url[: -len("/chat/completions")] if url.endswith("/chat/completions") else url


def load_config(env=None):
    env = os.environ if env is None else env
    upstream = (env.get("XBIN_LLM_UPSTREAM") or _legacy_upstream(env) or "").strip().rstrip("/")
    managed = not upstream
    try:
        max_conc = max(1, int(env.get("XBIN_LLM_MAX_CONCURRENCY", "4")))
    except ValueError:
        max_conc = 4
    try:
        timeout = float(env.get("XBIN_LLM_TIMEOUT", "600"))
    except ValueError:
        timeout = 600.0
    return LLMConfig(
        upstream=upstream or f"http://127.0.0.1:{MANAGED_PORT}/v1",
        model=env.get("XBIN_LLM_MODEL") or env.get("OLLAMA_MODEL") or DEFAULT_MODEL,
        api_key=env.get("XBIN_LLM_API_KEY", ""),
        managed=managed,
        autostart=env.get("XBIN_LLM_AUTOSTART", "1").strip().lower() not in ("0", "false", "no", "off"),
        max_concurrency=max_conc,
        timeout=timeout,
        image=env.get("XBIN_LLM_IMAGE") or "ollama/ollama",
        gpu=(env.get("XBIN_LLM_GPU") or "auto").strip().lower(),
        in_container=os.path.exists("/.dockerenv"),
    )


def worker_env(cfg, backend, llm_decl, rest_port):
    """Environment for a worker container: the generic XBIN_LLM_* names, plus
    the plugin's own variable names when its manifest maps them."""
    values = {
        "url": f"http://127.0.0.1:{rest_port}{GATEWAY_PREFIX}",
        "model": cfg.model,
        "api_key": f"{CALLER_PREFIX}{backend}",
    }
    env = {"XBIN_LLM_URL": values["url"], "XBIN_LLM_MODEL": values["model"],
           "XBIN_LLM_API_KEY": values["api_key"]}
    for key, var in ((llm_decl or {}).get("env") or {}).items():
        env[var] = values[key]
    return env


def _caller(request):
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    return token[len(CALLER_PREFIX):] if token.startswith(CALLER_PREFIX) else "external"


def _error(status, message, kind="xbin_llm_gateway"):
    # The OpenAI error shape, so client libraries surface the message.
    return JSONResponse({"error": {"message": message, "type": kind}}, status_code=status)


class Gateway:
    """The OpenAI-compatible pass-through plus its counters."""

    def __init__(self, cfg):
        self.cfg = cfg
        self._sem = asyncio.Semaphore(cfg.max_concurrency)
        self.in_flight = 0
        self.waiting = 0
        self.usage = {}           # caller -> {"requests", "errors", "prompt_tokens", "completion_tokens"}
        self.router = APIRouter()
        self.router.add_api_route(GATEWAY_PREFIX + "/{path:path}", self.proxy, methods=["GET", "POST"])
        self.router.add_api_route("/api/v1/llm/status", self.status_route, methods=["GET"])

    # -- accounting (runs on the event loop thread only) --------------------
    def _count(self, caller, ok=True, usage=None):
        u = self.usage.setdefault(caller, {"requests": 0, "errors": 0,
                                           "prompt_tokens": 0, "completion_tokens": 0})
        u["requests"] += 1
        if not ok:
            u["errors"] += 1
        for k in ("prompt_tokens", "completion_tokens"):
            if usage and isinstance(usage.get(k), int):
                u[k] += usage[k]

    def _headers(self):
        headers = {"Content-Type": "application/json"}
        if self.cfg.api_key:
            headers["Authorization"] = f"Bearer {self.cfg.api_key}"
        return headers

    async def _acquire(self):
        self.waiting += 1
        try:
            await self._sem.acquire()
        finally:
            self.waiting -= 1
        self.in_flight += 1

    def _release(self):
        self.in_flight -= 1
        self._sem.release()

    async def proxy(self, path: str, request: Request):
        caller = _caller(request)
        url = f"{self.cfg.upstream}/{path}"
        if request.method == "GET":
            try:
                resp = await run_in_threadpool(requests.get, url, headers=self._headers(), timeout=30)
            except requests.RequestException as e:
                return _error(503, f"LLM upstream unreachable at {self.cfg.upstream}: {e}")
            return Response(resp.content, status_code=resp.status_code,
                            media_type=resp.headers.get("content-type"))

        raw = await request.body()
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            return _error(400, "request body must be JSON", "invalid_request_error")
        if isinstance(body, dict) and body.get("model") in (None, "", "default"):
            body["model"] = self.cfg.model      # the fleet default
        stream = isinstance(body, dict) and bool(body.get("stream"))

        await self._acquire()
        try:
            resp = await run_in_threadpool(requests.post, url, json=body, headers=self._headers(),
                                           timeout=self.cfg.timeout, stream=stream)
        except requests.Timeout:
            self._release(); self._count(caller, ok=False)
            return _error(504, f"LLM upstream timed out after {self.cfg.timeout}s")
        except requests.RequestException as e:
            self._release(); self._count(caller, ok=False)
            return _error(503, f"LLM upstream unreachable at {self.cfg.upstream}: {e}")

        if not stream or resp.status_code >= 400:
            try:
                content = resp.content
            finally:
                resp.close(); self._release()
            usage = None
            try:
                usage = json.loads(content).get("usage")
            except Exception:
                pass
            self._count(caller, ok=resp.status_code < 400, usage=usage)
            return Response(content, status_code=resp.status_code,
                            media_type=resp.headers.get("content-type"))

        # Streaming: hold the concurrency slot until the upstream stream ends.
        chunks = resp.iter_content(chunk_size=None)

        async def relay():
            ok = True
            try:
                while True:
                    chunk = await run_in_threadpool(next, chunks, None)
                    if chunk is None:
                        break
                    yield chunk
            except Exception:
                ok = False
                raise
            finally:
                resp.close(); self._release(); self._count(caller, ok=ok)

        return StreamingResponse(relay(), status_code=resp.status_code,
                                 media_type=resp.headers.get("content-type"))

    def status(self):
        return {
            "upstream": self.cfg.upstream, "model": self.cfg.model,
            "managed": self.cfg.managed, "autostart": self.cfg.autostart,
            "reachable": reachable(self.cfg),
            "max_concurrency": self.cfg.max_concurrency,
            "in_flight": self.in_flight, "waiting": self.waiting,
            "usage": self.usage,
        }

    async def status_route(self):
        return await run_in_threadpool(self.status)


# ---------------------------------------------------------------------------
# Talking to the gateway from inside the orchestrator (the /summary route).
# ---------------------------------------------------------------------------

def complete(prompt, rest_port, caller="dashboard", max_tokens=200, timeout=60):
    """One chat completion through the gateway, so it shares the queue and the
    accounting with the workers. Raises on any failure."""
    resp = requests.post(
        f"http://127.0.0.1:{rest_port}{GATEWAY_PREFIX}/chat/completions",
        json={"messages": [{"role": "user", "content": prompt}],
              "max_tokens": max_tokens, "temperature": 0.1, "stream": False},
        headers={"Authorization": f"Bearer {CALLER_PREFIX}{caller}"}, timeout=timeout)
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"].strip()


# ---------------------------------------------------------------------------
# Bringing the shared server up (managed mode).
# ---------------------------------------------------------------------------

def reachable(cfg, timeout=3):
    headers = {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}
    try:
        return requests.get(f"{cfg.upstream}/models", headers=headers, timeout=timeout).status_code < 500
    except requests.RequestException:
        return False


def _model_names(cfg):
    resp = requests.get(f"{cfg.native_root}/api/tags", timeout=10)
    resp.raise_for_status()
    return [m.get("name", "") for m in resp.json().get("models", [])]


def model_present(cfg):
    want = cfg.model if ":" in cfg.model else f"{cfg.model}:latest"
    return any(name in (cfg.model, want) for name in _model_names(cfg))


def _gpu_flags(cfg, run):
    if cfg.gpu in ("0", "false", "no", "off"):
        return []
    if cfg.gpu in ("1", "true", "yes", "on"):
        return ["--gpus", "all"]
    rc = run(["docker", "info", "--format", "{{json .Runtimes}}"], capture_output=True, text=True)
    return ["--gpus", "all"] if rc.returncode == 0 and '"nvidia"' in (rc.stdout or "") else []


def _container_running(run):
    out = run(["docker", "ps", "--filter", f"name=^{MANAGED_CONTAINER}$", "--format", "{{.Names}}"],
              capture_output=True, text=True)
    return MANAGED_CONTAINER in (out.stdout or "")


def _start_container(cfg, cache_dir, log, run):
    names = run(["docker", "ps", "-a", "--filter", f"name=^{MANAGED_CONTAINER}$", "--format", "{{.Names}}"],
                capture_output=True, text=True)
    if MANAGED_CONTAINER in (names.stdout or ""):
        log(f"LLM: starting existing {MANAGED_CONTAINER} container")
        return run(["docker", "start", MANAGED_CONTAINER], capture_output=True, text=True).returncode == 0
    models_dir = os.path.join(cache_dir, "llm")
    os.makedirs(models_dir, exist_ok=True)
    base = ["docker", "run", "-d", "--name", MANAGED_CONTAINER, "--restart", "unless-stopped",
            "-p", f"127.0.0.1:{MANAGED_PORT}:{MANAGED_PORT}",
            "-v", f"{os.path.abspath(models_dir)}:/root/.ollama"]
    gpu = _gpu_flags(cfg, run)
    log(f"LLM: starting {cfg.image} as {MANAGED_CONTAINER} ({'GPU' if gpu else 'CPU only -- slow'}); "
        "the first start downloads the image")
    rc = run(base[:4] + gpu + base[4:] + [cfg.image], capture_output=True, text=True)
    if rc.returncode != 0 and gpu:
        log(f"LLM: GPU start failed ({(rc.stderr or '').strip()[:200]}); retrying on CPU")
        run(["docker", "rm", "-f", MANAGED_CONTAINER], capture_output=True, text=True)
        rc = run(base + [cfg.image], capture_output=True, text=True)
    if rc.returncode != 0:
        log(f"LLM: could not start {MANAGED_CONTAINER}: {(rc.stderr or '').strip()[:300]}")
        return False
    return True


def _pull(cfg, log):
    log(f"LLM: downloading model {cfg.model} (one-time; several GB)")
    last_status, last_pct = None, -10
    with requests.post(f"{cfg.native_root}/api/pull", json={"model": cfg.model, "stream": True},
                       stream=True, timeout=(10, 600)) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("error"):
                raise RuntimeError(msg["error"])
            status = msg.get("status", "")
            total, done = msg.get("total"), msg.get("completed")
            pct = int(done * 100 / total) if total and done else None
            changed = status != last_status
            if changed:                        # each layer reports its own 0-100%
                last_status, last_pct = status, -10
            if pct is not None:
                if pct >= last_pct + 10:
                    last_pct = pct - pct % 10
                    log(f"LLM: {status} {pct}%")
            elif changed:
                log(f"LLM: {status}")
    log(f"LLM: model {cfg.model} ready")


_ensure_lock = threading.Lock()


def ensure(cfg, cache_dir, log=print, run=subprocess.run, wait=60):
    """Make the shared LLM usable: reachable, and in managed mode with the
    model present. Returns ``(ok, detail)``; never raises.

    A model is downloaded only into the server xbin runs itself (the
    ``xbin-llm`` container). A server it merely found listening on the port
    belongs to someone else and is never modified."""
    with _ensure_lock:
        try:
            started = False
            if not reachable(cfg):
                if not cfg.managed:
                    return False, f"LLM upstream {cfg.upstream} is unreachable (XBIN_LLM_UPSTREAM)"
                if not cfg.autostart:
                    return False, f"no LLM server on :{MANAGED_PORT} and XBIN_LLM_AUTOSTART=0"
                if cfg.in_container:
                    return False, ("the orchestrator runs in a container, so it cannot manage a "
                                   "local LLM server; set XBIN_LLM_UPSTREAM (e.g. "
                                   f"http://host.docker.internal:{MANAGED_PORT}/v1)")
                if not _start_container(cfg, cache_dir, log, run):
                    return False, f"could not start the {MANAGED_CONTAINER} container"
                started = True
                deadline = time.time() + wait
                while not reachable(cfg):
                    if time.time() > deadline:
                        return False, f"{MANAGED_CONTAINER} did not answer within {wait}s"
                    time.sleep(1)
            if cfg.managed and not model_present(cfg):
                if not (started or _container_running(run)):
                    have = ", ".join(_model_names(cfg)) or "none"
                    return False, (f"model {cfg.model} is not on the LLM server already running on "
                                   f":{MANAGED_PORT} (it has: {have}). xbin only downloads models into "
                                   f"a server it runs itself: pull {cfg.model} there, or set "
                                   "XBIN_LLM_MODEL to a model it has")
                _pull(cfg, log)
            return True, "ready"
        except Exception as e:
            return False, f"LLM setup failed: {e}"

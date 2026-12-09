"""The fleet's shared LLM: gateway, SDK helper, configuration and auto-setup.

A stand-in OpenAI-compatible upstream runs in-process, and the gateway is served
on its own port, so nothing here needs a real model, a GPU or Docker. The
managed-server setup is driven with a fake `docker` runner.
"""
import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
import uvicorn
from fastapi import FastAPI

from xbin_orchestrator import llm
from xbin_orchestrator.plugin_manifest import manifest_llm


# --------------------------------------------------------------------------- #
# A stand-in upstream
# --------------------------------------------------------------------------- #
class Upstream:
    def __init__(self):
        self.requests = []          # (path, auth header, body)
        self.delay = 0.0
        self.active = self.max_active = 0
        self.models = ["qwen2.5-coder:7b"]
        self.pulled = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, payload, ctype="application/json"):
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/v1/models":
                    return self._send(200, {"data": [{"id": m} for m in outer.models]})
                if self.path == "/api/tags":
                    return self._send(200, {"models": [{"name": m} for m in outer.models]})
                self._send(404, {"error": "nope"})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
                outer.requests.append((self.path, self.headers.get("Authorization"), body))
                if self.path == "/api/pull":
                    outer.pulled.append(body["model"])
                    outer.models.append(body["model"])
                    lines = [{"status": "pulling manifest"},
                             {"status": "pulling abc", "total": 100, "completed": 50},
                             {"status": "pulling abc", "total": 100, "completed": 100},
                             {"status": "success"}]
                    return self._send(200, b"\n".join(json.dumps(l).encode() for l in lines))
                with outer._lock:
                    outer.active += 1
                    outer.max_active = max(outer.max_active, outer.active)
                try:
                    time.sleep(outer.delay)
                    if body.get("stream"):
                        chunks = b"".join(
                            f"data: {json.dumps({'choices': [{'delta': {'content': t}}]})}\n\n".encode()
                            for t in ("he", "llo")) + b"data: [DONE]\n\n"
                        return self._send(200, chunks, "text/event-stream")
                    reply = f"echo:{body['messages'][-1]['content']}"
                    self._send(200, {"choices": [{"message": {"role": "assistant", "content": reply}}],
                                     "usage": {"prompt_tokens": 3, "completion_tokens": 2}})
                finally:
                    with outer._lock:
                        outer.active -= 1

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/v1"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(gateway):
    app = FastAPI()
    app.include_router(gateway.router)
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    return server, f"http://127.0.0.1:{port}"


@pytest.fixture
def upstream():
    up = Upstream()
    yield up
    up.server.shutdown()


@pytest.fixture
def gateway(upstream):
    cfg = llm.LLMConfig(upstream=upstream.url, model="fleet-model", api_key="real-secret",
                        managed=False, max_concurrency=1, timeout=10)
    gw = llm.Gateway(cfg)
    server, base = _serve(gw)
    yield gw, base
    server.should_exit = True


def _chat(base, content, token="xbin-some_plugin", **extra):
    return requests.post(f"{base}{llm.GATEWAY_PREFIX}/chat/completions",
                         json={"messages": [{"role": "user", "content": content}], **extra},
                         headers={"Authorization": f"Bearer {token}"}, timeout=20)


# --------------------------------------------------------------------------- #
# Gateway
# --------------------------------------------------------------------------- #
def test_gateway_fills_model_swaps_credential_and_counts(gateway, upstream):
    gw, base = gateway
    r = _chat(base, "hi")
    assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == "echo:hi"
    path, auth, body = upstream.requests[-1]
    assert path == "/v1/chat/completions"
    assert body["model"] == "fleet-model"                  # default filled in
    assert auth == "Bearer real-secret"                    # caller token never reaches upstream

    _chat(base, "again", model="other-model")
    assert upstream.requests[-1][2]["model"] == "other-model"   # an explicit model is kept

    usage = gw.usage["some_plugin"]
    assert usage["requests"] == 2 and usage["prompt_tokens"] == 6 and usage["completion_tokens"] == 4


def test_gateway_caps_concurrency_and_queues(gateway, upstream):
    _gw, base = gateway
    upstream.delay = 0.2
    with ThreadPoolExecutor(max_workers=4) as pool:
        replies = list(pool.map(lambda i: _chat(base, f"q{i}"), range(4)))
    assert all(r.status_code == 200 for r in replies)
    assert upstream.max_active == 1                        # max_concurrency=1: queued, not rejected


def test_gateway_relays_streams(gateway, upstream):
    _gw, base = gateway
    r = _chat(base, "s", stream=True)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    assert b"data: [DONE]" in r.content and r.content.count(b"data:") == 3


def test_gateway_passes_through_gets(gateway):
    _gw, base = gateway
    assert requests.get(f"{base}{llm.GATEWAY_PREFIX}/models", timeout=5).json()["data"][0]["id"]


def test_gateway_upstream_down_is_a_clear_503():
    gw = llm.Gateway(llm.LLMConfig(upstream=f"http://127.0.0.1:{_free_port()}/v1", model="m",
                                   managed=False, timeout=3))
    server, base = _serve(gw)
    try:
        r = _chat(base, "x")
        assert r.status_code == 503
        assert "unreachable" in r.json()["error"]["message"]
        status = requests.get(f"{base}/api/v1/llm/status", timeout=10).json()
        assert status["reachable"] is False and status["usage"]["some_plugin"]["errors"] == 1
    finally:
        server.should_exit = True


# --------------------------------------------------------------------------- #
# SDK helper
# --------------------------------------------------------------------------- #
def test_sdk_llm_uses_injected_gateway(gateway, upstream, monkeypatch):
    import xbin
    _gw, base = gateway
    monkeypatch.setenv("XBIN_LLM_URL", base + llm.GATEWAY_PREFIX)
    monkeypatch.setenv("XBIN_LLM_API_KEY", "xbin-my_plugin")
    assert xbin.llm("hello", system="be brief") == "echo:hello"
    _path, _auth, body = upstream.requests[-1]
    assert body["messages"][0] == {"role": "system", "content": "be brief"}
    assert body["temperature"] == 0.0
    assert "my_plugin" in _gw.usage


def test_sdk_llm_raises_llmerror(monkeypatch):
    import xbin
    monkeypatch.setenv("XBIN_LLM_URL", f"http://127.0.0.1:{_free_port()}/api/v1/llm/v1")
    with pytest.raises(xbin.LLMError, match="unreachable"):
        xbin.llm("x", timeout=3)


# --------------------------------------------------------------------------- #
# Configuration, worker wiring, manifest
# --------------------------------------------------------------------------- #
def test_load_config_modes():
    managed = llm.load_config({})
    assert managed.managed and managed.upstream == "http://127.0.0.1:11434/v1"
    ext = llm.load_config({"XBIN_LLM_UPSTREAM": "https://llm.example/v1/", "XBIN_LLM_MODEL": "big"})
    assert not ext.managed and ext.upstream == "https://llm.example/v1" and ext.model == "big"
    legacy = llm.load_config({"OLLAMA_URL": "http://h:11434/v1/chat/completions", "OLLAMA_MODEL": "m"})
    assert legacy.upstream == "http://h:11434/v1" and legacy.model == "m" and not legacy.managed
    assert llm.load_config({"XBIN_LLM_AUTOSTART": "0"}).autostart is False


def test_worker_env_maps_declared_names():
    cfg = llm.LLMConfig(upstream="http://u/v1", model="m", api_key="secret")
    decl = manifest_llm({"llm": {"env": {"url": "TOOL_URL", "api_key": "TOOL_KEY", "bogus": "X",
                                         "model": "not a var name"}}})
    env = llm.worker_env(cfg, "my_plugin", decl, 8000)
    assert env["XBIN_LLM_URL"] == env["TOOL_URL"] == "http://127.0.0.1:8000/api/v1/llm/v1"
    assert env["XBIN_LLM_API_KEY"] == env["TOOL_KEY"] == "xbin-my_plugin"
    assert env["XBIN_LLM_MODEL"] == "m"
    assert "secret" not in env.values()                    # the real credential stays home
    assert set(env) == {"XBIN_LLM_URL", "XBIN_LLM_MODEL", "XBIN_LLM_API_KEY", "TOOL_URL", "TOOL_KEY"}


def test_manifest_llm_forms():
    assert manifest_llm({}) is None
    assert manifest_llm({"llm": True}) == {"required": True, "env": {}}
    assert manifest_llm({"llm": {"required": False}})["required"] is False


def test_preflight_knows_which_tiers_need_the_llm():
    from xbin_orchestrator import preflight
    from xbin_orchestrator.plugin_manifest import iter_plugin_dirs, read_manifest
    expected = sorted(
        m["name"] for root in iter_plugin_dirs([preflight.PLUGINS_DIR])
        for m in [read_manifest(root)]
        if (manifest_llm(m) or {}).get("required") and "full" in (m.get("tiers") or []))
    assert preflight._llm_users("full") == expected


# --------------------------------------------------------------------------- #
# Managed-server setup (fake docker)
# --------------------------------------------------------------------------- #
class FakeDocker:
    def __init__(self, runtimes='{"runc":{}}', fail_gpu=False, running=False):
        self.calls, self.runtimes, self.fail_gpu, self.running = [], runtimes, fail_gpu, running

    def __call__(self, cmd, **_kw):
        self.calls.append(cmd)
        out, rc, err = "", 0, ""
        if cmd[:2] == ["docker", "info"]:
            out = self.runtimes
        elif cmd[:2] == ["docker", "ps"] and self.running:
            out = llm.MANAGED_CONTAINER
        elif cmd[:2] == ["docker", "run"] and "--gpus" in cmd and self.fail_gpu:
            rc, err = 1, "could not select device driver"
        return type("R", (), {"returncode": rc, "stdout": out, "stderr": err})()

    def runs(self):
        return [c for c in self.calls if c[:2] == ["docker", "run"]]


def _unreachable_cfg(**kw):
    return llm.LLMConfig(upstream=f"http://127.0.0.1:{_free_port()}/v1", model="m", **kw)


def test_ensure_starts_managed_server_on_cpu(tmp_path):
    docker = FakeDocker()
    ok, detail = llm.ensure(_unreachable_cfg(), str(tmp_path), log=lambda m: None, run=docker, wait=0)
    assert not ok and "did not answer" in detail          # fake docker never brings it up
    (run,) = docker.runs()
    assert "--gpus" not in run
    assert run[run.index("-p") + 1] == f"127.0.0.1:{llm.MANAGED_PORT}:{llm.MANAGED_PORT}"
    assert run[run.index("-v") + 1] == f"{tmp_path}/llm:/root/.ollama"
    assert run[-1] == "ollama/ollama" and llm.MANAGED_CONTAINER in run


def test_ensure_uses_gpu_and_falls_back_to_cpu(tmp_path):
    docker = FakeDocker(runtimes='{"nvidia":{},"runc":{}}', fail_gpu=True)
    llm.ensure(_unreachable_cfg(), str(tmp_path), log=lambda m: None, run=docker, wait=0)
    first, second = docker.runs()
    assert "--gpus" in first and "--gpus" not in second


def test_ensure_never_starts_anything_for_external_autostart_off_or_in_container(tmp_path):
    for cfg in (_unreachable_cfg(managed=False), _unreachable_cfg(autostart=False),
                _unreachable_cfg(in_container=True)):
        docker = FakeDocker()
        ok, _detail = llm.ensure(cfg, str(tmp_path), log=lambda m: None, run=docker, wait=0)
        assert not ok and docker.calls == []


def test_ensure_pulls_a_missing_model_into_its_own_server(upstream, tmp_path):
    cfg = llm.LLMConfig(upstream=upstream.url, model="new-model", managed=True)
    logs = []
    ok, _ = llm.ensure(cfg, str(tmp_path), log=logs.append, run=FakeDocker(running=True), wait=0)
    assert ok and upstream.pulled == ["new-model"]
    assert any("ready" in l for l in logs) and any("50%" in l for l in logs)
    ok, _ = llm.ensure(cfg, str(tmp_path), log=logs.append, run=FakeDocker(running=True), wait=0)
    assert ok and upstream.pulled == ["new-model"]         # present now: no second pull


def test_ensure_never_modifies_a_server_it_did_not_start(upstream, tmp_path):
    """A server already listening on the port is someone else's: report the
    missing model and how to fix it, never download into it."""
    cfg = llm.LLMConfig(upstream=upstream.url, model="new-model", managed=True)
    ok, detail = llm.ensure(cfg, str(tmp_path), log=lambda m: None, run=FakeDocker(running=False), wait=0)
    assert not ok and upstream.pulled == []
    assert "qwen2.5-coder:7b" in detail and "XBIN_LLM_MODEL" in detail


# --------------------------------------------------------------------------- #
# Orchestrator wiring: starting a plugin that declares [llm]
# --------------------------------------------------------------------------- #
def test_plugin_start_prepares_llm_and_injects_env(monkeypatch, clean_redis):
    """bg_start_plugin brings the LLM up for a plugin that requires it, and
    hands the gateway to its container under the names its manifest maps."""
    from xbin_orchestrator import main as orch

    commands, ensured = [], []
    monkeypatch.setattr(orch.subprocess, "run",
                        lambda cmd, **kw: commands.append(cmd) or type("R", (), {"returncode": 0})())
    monkeypatch.setattr(orch, "_build_plugin_image", lambda *a, **k: None)
    monkeypatch.setattr(orch.llm, "ensure", lambda cfg, cache, log=None: ensured.append(cfg) or (True, "ready"))

    name, category = "bind_se", "equation_recovery"
    orch.bg_start_plugin(name, category)
    run = next(c for c in commands if c[:2] == ["docker", "run"])
    env = dict(run[i + 1].split("=", 1) for i, a in enumerate(run) if a == "-e")

    assert ensured, "a plugin with [llm] required must bring the shared LLM up first"
    gateway = f"http://127.0.0.1:{orch.REST_PORT}{llm.GATEWAY_PREFIX}"
    assert env["XBIN_LLM_URL"] == gateway
    decl = manifest_llm(orch.read_manifest(orch.get_plugin_path_and_context(name, category)[0]))
    for key, var in decl["env"].items():                  # the plugin's own variable names
        assert env[var] == {"url": gateway, "model": orch.LLM_CONFIG.model,
                            "api_key": f"xbin-{name}"}[key]


def test_plugin_start_skips_llm_setup_when_not_required(monkeypatch, clean_redis):
    from xbin_orchestrator import main as orch
    commands, ensured = [], []
    monkeypatch.setattr(orch.subprocess, "run",
                        lambda cmd, **kw: commands.append(cmd) or type("R", (), {"returncode": 0})())
    monkeypatch.setattr(orch, "_build_plugin_image", lambda *a, **k: None)
    monkeypatch.setattr(orch.llm, "ensure", lambda *a, **k: ensured.append(1) or (True, "ready"))
    orch.bg_start_plugin("radare_boundaries", "function_boundary")    # declares no [llm]
    assert not ensured
    run = next(c for c in commands if c[:2] == ["docker", "run"])
    assert any(a.startswith("XBIN_LLM_URL=") for a in run)            # still reachable if it wants

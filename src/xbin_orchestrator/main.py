import os
import re
import json
import threading
from concurrent import futures
import time
import subprocess
import shutil
import hashlib
import importlib.util
import sys
import tempfile
import uuid
import webbrowser
import socket
import argparse
import argcomplete

import grpc
import redis
import requests
from fastapi import FastAPI, HTTPException, UploadFile, File, BackgroundTasks, Form
from fastapi.responses import HTMLResponse
import uvicorn

# Fix gRPC relative import issues when installed as a package
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    import orchestrator_pb2
    import orchestrator_pb2_grpc
except (ImportError, ValueError):
    from . import orchestrator_pb2
    from . import orchestrator_pb2_grpc

try:
    from plugin_manifest import (DEFAULT_WEIGHT, collect_backend_weights, collect_display_specs,
                                 manifest_llm, manifest_mounts, manifest_shm_size, read_manifest,
                                 manifest_host_mounts, manifest_env_passthrough,
                                 manifest_consumes, manifest_accepts,
                                 manifest_verification, verification_env)
    import binfmt
    import display
    import llm
    import planner
    import standards
    import evidence
except ImportError:
    from .plugin_manifest import (DEFAULT_WEIGHT, collect_backend_weights, collect_display_specs,
                                  manifest_llm, manifest_mounts, manifest_shm_size, read_manifest,
                                  manifest_host_mounts, manifest_env_passthrough,
                                  manifest_consumes, manifest_accepts,
                                 manifest_verification, verification_env)
    from . import binfmt
    from . import display
    from . import llm
    from . import planner
    from . import standards
    from . import evidence

# ==========================================
# CONFIGURATION
# ==========================================
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
GRPC_PORT = "[::]:50051"
# REST + dashboard port: XBIN_REST_PORT or --rest-port (workers are told it).
REST_PORT = int(os.getenv("XBIN_REST_PORT", "8000"))
# The fleet's shared LLM (see llm.py): one OpenAI-compatible gateway every
# worker -- and the /summary route -- talks to, configured by XBIN_LLM_*.
LLM_CONFIG = llm.load_config()
LLM_GATEWAY = llm.Gateway(LLM_CONFIG)
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DEFAULT_PLUGINS_DIR = os.getenv("XBIN_PLUGINS_DIR") or os.path.join(_REPO_ROOT, "plugins")
PLUGIN_DIRS = [DEFAULT_PLUGINS_DIR]
EXPLICIT_PLUGINS = []
UPLOAD_DIR = os.getenv("XBIN_UPLOAD_DIR") or os.path.join(_REPO_ROOT, "uploads")
REFERENCE_DIR = os.getenv("XBIN_REFERENCE_DIR") or os.path.join(_REPO_ROOT, "references")
CACHE_DIR = os.getenv("XBIN_CACHE_DIR") or os.path.join(_REPO_ROOT, "cache")

# Scratch/temp on the big disk, NOT root. This server's /tmp lives on the small
# root filesystem (~50G free); the repo (and Docker's data-root) live on the
# multi-TB /evaldisk. Point every host-side tempfile (the plugin build staging in
# _build_plugin_image, a plugin's per-run config temps, etc.) at a repo-local scratch
# dir so a build or run can never fill root. Container-internal scratch already
# lands on evaldisk via Docker's data-root. Override with XBIN_TMPDIR if desired.
SCRATCH_DIR = os.getenv("XBIN_TMPDIR") or os.path.join(_REPO_ROOT, ".xbin_scratch")
try:
    os.makedirs(SCRATCH_DIR, exist_ok=True)
    os.environ["TMPDIR"] = os.environ["TMP"] = os.environ["TEMP"] = SCRATCH_DIR
    tempfile.tempdir = SCRATCH_DIR
except OSError:
    pass  # fall back to the system default rather than refusing to start

# Generic worker env passthrough: forward an operator-specified allowlist of env
# vars from the orchestrator's environment into every worker container (via
# `docker run -e`) when they are set. Empty by default (nothing forwarded), so
# behaviour is unchanged unless configured. Set XBIN_WORKER_ENV_PASSTHROUGH to a
# comma-separated list to enable -- e.g. to tune a plugin's worker knobs at fleet
# start without rebuilding its image. Deliberately plugin-agnostic: no plugin- or
# tool-specific variable names live in the orchestrator core.
WORKER_ENV_PASSTHROUGH = tuple(
    v.strip() for v in os.getenv("XBIN_WORKER_ENV_PASSTHROUGH", "").split(",") if v.strip()
)

# Planning (see planner.py). With nothing requested, a binary gets every
# analysis an installed plugin can produce for it; the plugins a plan needs are
# started on demand (XBIN_AUTOSPAWN=0: only plugins already running take part).
# After the first pass, up to XBIN_REFINE_ROUNDS rounds ask tools to re-examine
# disputed, failed or single-source results, at most XBIN_REFINE_MAX_ITEMS
# items per tool per round.
AUTOSPAWN = os.getenv("XBIN_AUTOSPAWN", "1") != "0"
REFINE_ROUNDS = int(os.getenv("XBIN_REFINE_ROUNDS", "2"))
REFINE_MAX_ITEMS = int(os.getenv("XBIN_REFINE_MAX_ITEMS", "1000"))
# A planned plugin that has not registered this long after planning (image
# builds included), or a worker silent this long mid-run, is given up on.
START_TIMEOUT = float(os.getenv("XBIN_START_TIMEOUT", "3600"))
WORKER_TIMEOUT = float(os.getenv("XBIN_WORKER_TIMEOUT", "60"))
# A verifier draining a round that has not reported after this long is
# recorded as stopped, so verification never holds a plan open forever.
VERIFY_TIMEOUT = float(os.getenv("XBIN_VERIFY_TIMEOUT", "900"))

# Per-backend consensus weights (multiplied into each result's raw confidence).
# Deliberately NOT a literal table: each plugin declares its own weight in its
# `xbin-plugin.toml`, so adding or retuning a tool never touches the core. The
# map is rebuilt from the discovered plugin dirs (in-tree and out-of-tree alike);
# a backend with no manifest keeps the DEFAULT_WEIGHT fallback.
BACKEND_WEIGHTS = {}

# Operator escape hatch: XBIN_BACKEND_WEIGHTS='{"<backend>": 0.8}' overrides whatever
# the manifests declare, for tuning a running fleet without editing plugins.
def _operator_weight_overrides():
    raw = os.getenv("XBIN_BACKEND_WEIGHTS", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return {str(k): float(v) for k, v in parsed.items()}
    except Exception:
        return {}

# category -> [(backend, presentation declaration)], from every manifest's
# [display.<category>] tables. Rebuilt alongside BACKEND_WEIGHTS.
DISPLAY_SPECS = {}

def refresh_backend_weights(fallback_names=None):
    """Rebuild BACKEND_WEIGHTS (and DISPLAY_SPECS) from on-disk plugin manifests, in place."""
    weights = collect_backend_weights(PLUGIN_DIRS, EXPLICIT_PLUGINS, fallback_names)
    weights.update(_operator_weight_overrides())
    BACKEND_WEIGHTS.clear()
    BACKEND_WEIGHTS.update(weights)
    specs = collect_display_specs(PLUGIN_DIRS, EXPLICIT_PLUGINS, fallback_names)
    DISPLAY_SPECS.clear()
    DISPLAY_SPECS.update(specs)
    return BACKEND_WEIGHTS

MARGIN_THRESHOLD = 0.05

# How results that break their category's standard format (standards.py) are
# handled: "strict" rejects them and tells the plugin why; "warn" accepts them
# and records the problems on the hypothesis (`schema_errors`).
SCHEMA_MODE = "warn" if os.getenv("XBIN_SCHEMA_MODE", "strict").strip().lower() == "warn" else "strict"

def _corroborated(support):
    """A claim's score from each producer's weighted confidence, combined as
    independent evidence: 1 - prod(1 - s). One producer keeps its own score;
    every further tool that makes the same claim raises it, never past 1."""
    doubt = 1.0
    for s in support.values():
        doubt *= 1.0 - max(0.0, min(1.0, float(s or 0)))
    return round(1.0 - doubt, 3)

def _new_item():
    return {"status": "PENDING", "hypotheses": [], "verifications": [], "revision": 0}

def _migrate_payloads(hyp):
    """Give a hypothesis stored before payload variants were kept its
    ``payloads`` / ``producer_payload`` / ``selected_payload``, in place."""
    if "payloads" in hyp:
        return hyp
    first = evidence.payload_digest(hyp.get("data"))
    producers = hyp.get("producers") or [hyp.get("backend")]
    payloads = {first: {"data": hyp.get("data"), "producers": []}}
    pointer = {}
    for p in producers:
        data = (hyp.get("evidence") or {}).get(p, hyp.get("data"))
        d = evidence.payload_digest(data)
        payloads.setdefault(d, {"data": data, "producers": []})["producers"].append(p)
        pointer[p] = d
    hyp.pop("evidence", None)
    hyp.update(payloads=payloads, producer_payload=pointer, selected_payload=first)
    hyp.setdefault("base_score", _corroborated(hyp.get("support") or {}) if hyp.get("support") else hyp.get("score", 0))
    return hyp

def _top_fact(state):
    """``(hypothesis id, selected payload)`` of an item's leading answer."""
    hyps = state.get("hypotheses") or []
    return (hyps[0].get("id"), hyps[0].get("selected_payload")) if hyps else (None, None)

def _record_dependencies(bb_key, stamp):
    """Index a stamp under each item it essentially depended on, so a change
    there can mark it stale (section "Dependency freshness" of
    docs/verification.md). Only facts the check actually consumed are listed."""
    for dep in (stamp.get("receipt") or {}).get("dependencies") or []:
        if not isinstance(dep, dict) or not dep.get("essential") or not dep.get("category") or not dep.get("item_key"):
            continue
        dep_key = _canonical_item_key(dep["category"], dep["item_key"])
        r.hset(f"xbin:deps:{dep['category']}:{dep_key}", f"{bb_key}|{stamp['stamp_id']}",
               json.dumps({"hypothesis_id": dep.get("hypothesis_id"), "payload_digest": dep.get("payload_digest")}))

def _invalidate_dependents(category, item_key, old_fact, new_fact, binary_changed=False):
    """The leading answer of ``category/item_key`` changed from ``old_fact``:
    every stamp that essentially relied on the old answer is marked stale (its
    receipt is kept for audit), and its item gets one re-check request per
    change. Runs outside the changed item's lock."""
    index_key = f"xbin:deps:{category}:{item_key}"
    entries = r.hgetall(index_key)
    if not entries:
        return
    by_item = {}
    for field, raw in entries.items():
        bb_key, stamp_id = field.rsplit("|", 1)
        dep = json.loads(raw)
        relied = (dep.get("hypothesis_id") in (None, old_fact[0])
                  and dep.get("payload_digest") in (None, old_fact[1]))
        still = (dep.get("hypothesis_id") in (None, new_fact[0])
                 and dep.get("payload_digest") in (None, new_fact[1]))
        if binary_changed or (relied and not still):
            by_item.setdefault(bb_key, []).append(stamp_id)
            r.hdel(index_key, field)
    for bb_key, stamp_ids in by_item.items():
        with _item_lock(bb_key):
            raw = r.get(bb_key)
            if not raw:
                continue
            state = json.loads(raw)
            marked = []
            for v in state.get("verifications") or []:
                if v.get("stamp_id") in stamp_ids and not v.get("stale"):
                    v["stale"] = True
                    v["stale_reason"] = f"depended on {category}/{item_key} {old_fact[0]}, now {new_fact[0]}"
                    marked.append(v["stamp_id"])
            if not marked:
                continue
            state["dep_epoch"] = state.get("dep_epoch", 0) + 1
            state["revision"] = state.get("revision", 0) + 1
            r.set(bb_key, json.dumps(state))
            cat, key = bb_key.split(":", 3)[2:]
            sys_log(f"Stale checks: {len(marked)} on {cat}/{key} (dependency {category}/{item_key} changed)")
            r.publish("xbin:events", json.dumps({
                "type": "BLACKBOARD_UPDATE", "analysis_type": cat, "item_key": key,
                "top_hypothesis": state["hypotheses"][0] if state.get("hypotheses") else None,
                "status": state.get("status"), "binary_id": state.get("binary_id", ""),
                "context_id": state.get("context_id", ""), "revision": state["revision"],
                "stale_checks": marked, "recheck": True}))

def _after_change(category, item_key, before, after, binary_changed=False):
    if binary_changed or before != after:
        threading.Thread(target=_invalidate_dependents, daemon=True,
                         args=(category, item_key, before, after, binary_changed)).start()

def _consensus_status(hypotheses, category=None):
    """CONFLICTED when the top two hypotheses make different claims and their
    score gap is within MARGIN_THRESHOLD; otherwise RESOLVED. A hypothesis id is
    the hash of its claim (standards.claim), so distinct ids mean distinct
    claims. Expects score-descending order. Results of a category that is not
    compared (renderings: standards.compared) are alternatives, never a
    conflict."""
    if len(hypotheses) > 1 and standards.compared(category):
        top, runner_up = hypotheses[0], hypotheses[1]
        if top["id"] != runner_up["id"] and (top["score"] - runner_up["score"]) <= MARGIN_THRESHOLD:
            return "CONFLICTED"
    return "RESOLVED"

# Every blackboard write (PostResult / SubmitVerification / UpdateRank) is a
# read-modify-write of one JSON blob, and the gRPC server runs handlers on a
# thread pool. Without serialization two workers posting to the same item at
# once both read the old state and the second write silently drops the first's
# hypothesis. One lock per item key keeps writes to different items concurrent.
# The orchestrator is the blackboard's only writer and refuses to start beside
# another instance (see main()), so an in-process lock is sufficient.
_item_locks = {}
_item_locks_guard = threading.Lock()

def _item_lock(bb_key):
    with _item_locks_guard:
        lock = _item_locks.get(bb_key)
        if lock is None:
            lock = _item_locks[bb_key] = threading.Lock()
        return lock

def _register_binary(path, filename, requested=()):
    """Record an uploaded binary under its identity (sha256 of its bytes) and
    make it the current one. Results are attributed to a binary by this id.
    The record carries what kind of binary it is (binfmt.identify) and the
    analyses asked for."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    binary = {"id": h.hexdigest(), "filename": filename, "size": os.path.getsize(path),
              "uploaded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              **binfmt.identify(path), "requested": list(requested)}
    # Upload order: a late write about an earlier upload never replaces an
    # item that now describes a later one.
    binary["seq"] = int(r.incr("xbin:binary_seq"))
    binary["context_id"] = evidence.context_id(binary)
    r.hset("xbin:binaries", binary["id"], json.dumps(binary))
    r.set("xbin:current_binary", binary["id"])
    return binary

def _binary(binary_id):
    raw = r.hget("xbin:binaries", binary_id) if binary_id else None
    return json.loads(raw) if raw else None

# ------------------------------------------------------------------ plans --
# One plan per binary (planner.py): which plugins analyse it, in what order,
# and what they are asked to improve. Stored at xbin:plan:<binary id>; every
# change happens under the plan's lock, and RUN events go out after it is saved.

def _plan_lock(binary_id):
    return _item_lock(f"plan:{binary_id}")

def _load_plan(binary_id):
    raw = r.get(f"xbin:plan:{binary_id}") if binary_id else None
    return json.loads(raw) if raw else None

def _save_plan(plan):
    r.set(f"xbin:plan:{plan['binary_id']}", json.dumps(plan))
    r.sadd("xbin:plans", plan["binary_id"])

def _alive_workers():
    """``category/name`` of every registered worker that is heartbeating."""
    health, now, alive = r.hgetall("xbin:worker_health"), time.time(), set()
    for worker_id, info in r.hgetall("xbin:active_workers").items():
        try:
            h = json.loads(health.get(worker_id) or "{}")
        except ValueError:
            continue
        if now - h.get("last_heartbeat", 0) < 15 and h.get("message") != "SHUTDOWN" and ":" in info:
            alive.add(info.replace(":", "/", 1))
    return alive

def _plugin_spec(p):
    return planner.spec(p["name"], p["category"], is_validator=p.get("is_validator", False),
                        is_ranker=p.get("is_ranker", False), consumes=p.get("consumes") or [],
                        accepts=p.get("accepts") or {}, verification=p.get("verification") or {})

def _boards(binary_id, categories):
    """This binary's items in ``categories``: {category: {item_key: state}}."""
    out = {}
    for cat in categories:
        board = {}
        for key in r.scan_iter(f"xbin:bb:{cat}:*", count=500):
            raw = r.get(key)
            if not raw:
                continue
            state = json.loads(raw)
            if state.get("binary_id") in (binary_id, None, ""):
                board[key.split(":", 3)[3]] = state
        out[cat] = board
    return out

def _run_event(binary, plan, key, mode, items=None):
    st = plan["steps"][key]
    st.update(state="dispatched", mode=mode, since=time.time())
    return {"type": "RUN", "target": key, "mode": mode, "round": plan["round"],
            "binary_id": binary["id"], "filename": binary["filename"],
            "path": f"/app/uploads/{binary['filename']}", "context_id": binary.get("context_id", ""),
            "requested": sorted(plan["categories"]), "items": items or []}

def _verify_event(binary, plan, key):
    """A RUN asking a verifier to drain its checks for this binary. Unlike a
    producer's run it leaves the step reactive: only its verify record moves."""
    st = plan["steps"][key]
    st.setdefault("verify", {})["since"] = time.time()
    return {"type": "RUN", "target": key, "mode": "verify", "round": plan["round"],
            "binary_id": binary["id"], "filename": binary["filename"],
            "path": f"/app/uploads/{binary['filename']}", "context_id": binary.get("context_id", ""),
            "requested": sorted(plan["categories"]), "items": []}

def _advance(binary_id):
    """Dispatch whatever can run now; when every producer has finished, start
    a refinement round or complete the plan."""
    events = []
    with _plan_lock(binary_id):
        plan, binary = _load_plan(binary_id), _binary(binary_id)
        if not plan or not binary or plan["phase"] == "complete":
            return
        alive = _alive_workers()
        for key in planner.runnable(plan):
            if key in alive:
                events.append(_run_event(binary, plan, key, "analyze"))
        if planner.settled(plan) and plan.get("verified_round") != plan["round"]:
            # Verify this round before deciding what needs work: a
            # contradiction found now is a reason to refine.
            if plan["phase"] != "verifying":
                for key in planner.start_verification(plan, alive):
                    events.append(_verify_event(binary, plan, key))
                if events:
                    sys_log(f"Plan {binary_id[:12]}: verifying round {plan['round']}: "
                            + ", ".join(e["target"] for e in events if e.get("mode") == "verify"))
            if planner.verification_drained(plan):
                plan["verified_round"] = plan["round"]
        if planner.settled(plan) and plan.get("verified_round") == plan["round"]:
            assignments = {}
            if plan["round"] < REFINE_ROUNDS:
                # Renderings (not compared) have nothing for another tool to confirm.
                work = planner.needs_work(plan, _boards(binary_id, [c for c in plan["categories"]
                                                                    if standards.compared(c)]))
                assignments = {k: v for k, v in planner.assign(plan, work, REFINE_MAX_ITEMS).items() if k in alive}
            if assignments:
                plan["round"] += 1
                plan["phase"] = "refining"
                for key, items in assignments.items():
                    events.append(_run_event(binary, plan, key, "refine", items))
                sys_log(f"Plan {binary_id[:12]}: refinement round {plan['round']}: "
                        + ", ".join(f"{k} ({len(v)} items)" for k, v in assignments.items()))
            else:
                plan["phase"] = "complete"
                plan["completed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                events.append({"type": "PLAN_COMPLETE", "binary_id": binary_id, "summary": planner.summary(plan)})
                sys_log(f"Plan {binary_id[:12]} complete: {planner.summary(plan)['steps']}")
        _save_plan(plan)
    for event in events:
        if event["type"] == "RUN":
            sys_log(f"Dispatch: {event['target']} {event['mode']} {binary['filename']}"
                    + (f" ({len(event['items'])} items)" if event["items"] else ""))
        r.publish("xbin:events", json.dumps(event))

def _plan_binary(binary, requested, background_tasks=None):
    """Plan ``binary`` against the installed plugins, start what the plan
    needs, and dispatch what can run."""
    plugins = {f"{p['category']}/{p['name']}": p for p in list_available_plugins()["plugins"]}
    plan = planner.build_plan(binary, requested, [_plugin_spec(p) for p in plugins.values()])
    alive = _alive_workers()
    for key, st in plan["steps"].items():
        st["since"] = time.time()
        if st["state"] not in ("waiting", "reactive") or key in alive:
            continue
        status = plugins.get(key, {}).get("status")
        if status in ("RUNNING", "BUILDING", "STARTING"):
            continue
        if AUTOSPAWN and background_tasks is not None:
            sys_log(f"Starting {key} for {binary['filename']}")
            background_tasks.add_task(bg_start_plugin, st["name"], st["category"])
        elif st["role"] == "producer":
            st.update(state="skipped", reason="not running (start it to include it)")
    with _plan_lock(binary["id"]):
        _save_plan(plan)
    sys_log(f"Plan {binary['id'][:12]} ({binary['format']}/{binary['arch']}): "
            + ", ".join(f"{k} {st['state']}" for k, st in sorted(plan["steps"].items()))
            + (f"; unserved: {plan['unserved']}" if plan["unserved"] else ""))
    return plan

def _worker_joined(category, name, is_validator=False, is_ranker=False):
    """A worker registered: give it its part of every unfinished plan (and of
    the current binary's plan, which it joins if it was not in it). A step it
    was running when it went away runs again."""
    key, current = f"{category}/{name}", r.get("xbin:current_binary")
    spec = None
    for binary_id in r.smembers("xbin:plans"):
        events = []
        with _plan_lock(binary_id):
            plan, binary = _load_plan(binary_id), _binary(binary_id)
            if not plan or not binary or (plan["phase"] == "complete" and binary_id != current):
                continue
            st = plan["steps"].get(key)
            if st is None:
                if binary_id != current:
                    continue
                if spec is None:
                    info = next((p for p in list_available_plugins()["plugins"]
                                 if p["name"] == name and p["category"] == category), None)
                    spec = _plugin_spec(info) if info else planner.spec(
                        name, category, is_validator=is_validator, is_ranker=is_ranker)
                ok, why = planner.accepts(spec, binary)
                planner.add_step(plan, spec, "waiting" if ok else "skipped")
                st = plan["steps"][key]
                st.update(reason=why, since=time.time())
                if ok and st["role"] == "producer":
                    plan["phase"] = "analyzing"
                    sys_log(f"Plan {binary_id[:12]}: {key} joined")
            if st["role"] == "producer":
                if st["state"] in ("dispatched", "running") or (
                        st["state"] == "skipped" and str(st.get("reason", "")).startswith("not running")):
                    st.update(state="waiting", reason=None, since=time.time())
            elif st["state"] == "skipped":
                pass
            elif st["role"] == "verifier" and plan["phase"] == "verifying":
                st["verify"] = {"round": plan["round"], "state": "dispatched"}
                events.append(_verify_event(binary, plan, key))
            elif any(_boards(binary_id, [category]).values()):
                events.append(_run_event(binary, plan, key, "review"))
                st["state"] = "reactive"
            _save_plan(plan)
        for event in events:
            r.publish("xbin:events", json.dumps(event))
        _advance(binary_id)

def _give_up(key, reason, states=("waiting", "dispatched", "running")):
    """Mark ``key``'s unfinished steps failed in every open plan."""
    for binary_id in r.smembers("xbin:plans"):
        changed = False
        with _plan_lock(binary_id):
            plan = _load_plan(binary_id)
            st = plan and plan["steps"].get(key)
            if st and plan["phase"] != "complete" and st["state"] in states:
                st.update(state="done" if st.get("mode") == "refine" else "failed", detail=reason)
                if st.get("mode") == "refine":
                    st["refines"] = False
                _save_plan(plan)
                changed = True
        if changed:
            sys_log(f"Plan {binary_id[:12]}: {key} {reason}")
            _advance(binary_id)

def _verification_ended(binary_id, key, outcome, why):
    with _plan_lock(binary_id):
        plan = _load_plan(binary_id)
        if not plan or not planner.record_verification(plan, key, outcome, why):
            return
        _save_plan(plan)
    sys_log(f"Plan {binary_id[:12]}: verification by {key} {outcome} ({why})")
    _advance(binary_id)

def _plan_watchdog():
    """Give up on planned plugins that never came up and on workers that went
    silent mid-run, so the plans waiting on them can finish."""
    while True:
        time.sleep(10)
        try:
            alive, now = _alive_workers(), time.time()
            for binary_id in r.smembers("xbin:plans"):
                plan = _load_plan(binary_id)
                if not plan or plan["phase"] == "complete":
                    continue
                for key, st in plan["steps"].items():
                    v = st.get("verify") or {}
                    if st["role"] == "verifier" and v.get("state") in ("dispatched", "running") \
                            and v.get("round") == plan["round"]:
                        quiet = now - v.get("since", now)
                        if key not in alive and quiet > 15:
                            _verification_ended(binary_id, key, "unavailable", "verifier stopped running")
                        elif quiet > VERIFY_TIMEOUT:
                            _verification_ended(binary_id, key, "stopped", f"no report in {int(quiet)}s")
                        continue
                    idle = now - st.get("since", now)
                    if key in alive:
                        # Alive but never took the work (busy with another
                        # binary for that long, or an SDK that predates RUN).
                        if st["state"] == "dispatched" and idle > START_TIMEOUT:
                            _give_up(key, f"never acknowledged its dispatch ({int(idle)}s)", ("dispatched",))
                        continue
                    if st["state"] == "waiting" and idle > START_TIMEOUT:
                        _give_up(key, f"never came up ({int(idle)}s)", ("waiting",))
                    elif st["state"] in ("dispatched", "running") and idle > WORKER_TIMEOUT:
                        _give_up(key, "worker stopped responding", ("dispatched", "running"))
        except Exception as e:
            print(f"[plan watchdog] {e}")

def _canonical_item_key(category, item_key):
    """The blackboard key for ``item_key``: its canonical form in a category
    with a standard format (standards.canonical_key), unchanged otherwise."""
    return standards.canonical_key(category, item_key) or item_key

def _result_preview(data, limit=60):
    """Short, schema-agnostic rendering of a result payload for the system log."""
    text = data if isinstance(data, str) else json.dumps(data, sort_keys=True)
    return text if len(text) <= limit else text[:limit - 1] + "…"

r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)

def sys_log(msg):
    timestamp = time.strftime("%H:%M:%S")
    entry = f"[{timestamp}] {msg}"
    print(entry)
    r.lpush("xbin:syslogs", entry)
    r.ltrim("xbin:syslogs", 0, 4999)  # keep enough for a full ~100-function verbose run

def set_plugin_state(name, category, status, error=None):
    state = {"status": status, "last_update": time.time()}
    if error: state["error"] = error
    r.set(f"xbin:plugin_state:{category}:{name}", json.dumps(state))

def _grpc_port_number():
    """Numeric port out of GRPC_PORT's "[::]:50051" bind spec."""
    try:
        return int(GRPC_PORT.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return 50051

def _port_in_use(port, host="127.0.0.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0

def ensure_redis():
    try:
        r.ping()
    except redis.ConnectionError:
        if os.path.exists("/.dockerenv") or REDIS_HOST != "localhost": exit(1)
        try:
            check = subprocess.run(["docker", "ps", "-a", "--filter", "name=xbin-redis", "--format", "{{.Names}}"], capture_output=True, text=True)
            if "xbin-redis" in check.stdout:
                subprocess.run(["docker", "start", "xbin-redis"], check=True, stdout=subprocess.DEVNULL)
            else:
                subprocess.run(["docker", "run", "-d", "--name", "xbin-redis", "-p", "6379:6379", "redis:alpine"], check=True, stdout=subprocess.DEVNULL)
            for _ in range(10):
                try:
                    if r.ping(): return
                except: time.sleep(1)
            exit(1)
        except: exit(1)

def cleanup_stale_plugins():
    try:
        sys_log("Cleanup stale containers...")
        subprocess.run("docker rm -f $(docker ps -aq --filter name=xbin-worker-)", shell=True, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        r.delete("xbin:active_workers")
        r.delete("xbin:worker_health")
        r.delete("xbin:syslogs")
        
        # Reset building states
        keys = r.keys("xbin:plugin_state:*")
        for k in keys:
            state = json.loads(r.get(k))
            if state.get("status") in ["BUILDING", "STARTING"]:
                parts = k.split(":")
                if len(parts) >= 4:
                    set_plugin_state(parts[3], parts[2], "STOPPED")
    except: pass

# ==========================================
# MULTI-ANALYSIS BLACKBOARD API
# ==========================================
app = FastAPI(title="xbin Multi-Analysis Orchestrator", version="1.8.0")
app.include_router(LLM_GATEWAY.router)

os.makedirs(UPLOAD_DIR, exist_ok=True)

# REFERENCE_DIR is deliberately NOT created. It is an optional, operator-curated
# library of reference binaries; an installation that has none should not have an
# empty directory conjured into its repo root on every startup. Both readers --
# list_references() and the reference_name branch of upload_binary() -- treat its
# absence as "no references available", so everything downstream degrades to the
# plugin's own baked default.

def _make_world_writable(path):
    """Create a host dir that worker containers can write to.

    Every bind-mount handed to a worker needs this: containers run as their own
    uid (not the orchestrator's), so a default-owned host dir leaves the worker
    unable to write the sidecars and caches it mounts the dir for."""
    os.makedirs(path, exist_ok=True)
    try:
        os.chmod(path, 0o777)
    except OSError:
        pass
    return path

# uploads/ is bind-mounted into every worker container regardless of plugin.
# Per-plugin cache mounts are created on demand from each manifest's [[mounts]].
_make_world_writable(UPLOAD_DIR)

def get_container_name(name: str, category: str):
    return f"xbin-worker-{category.strip()}-{name.strip()}"

@app.get("/api/v1/system/logs")
def get_system_logs():
    logs = r.lrange("xbin:syslogs", 0, -1)
    return {"logs": "\n".join(reversed(logs))}

@app.post("/api/v1/session/clear")
def clear_session():
    r.flushdb()
    sys_log("Session cleared.")
    return {"status": "success"}

@app.get("/api/v1/health")
def get_health():
    health_data = r.hgetall("xbin:worker_health")
    workers = []
    now = time.time()
    for worker_id, val in health_data.items():
        data = json.loads(val)
        workers.append({
            "worker_id": worker_id, 
            "status": "HEALTHY" if (now - data["last_heartbeat"]) < 10 else "DEAD",
            "last_beat": data["last_heartbeat"]
        })
    return {"orchestrator": "HEALTHY", "worker_fleet": workers}

def list_references():
    """Reference binaries available in the server-side library (name -> path)."""
    refs = {}
    try:
        for fn in sorted(os.listdir(REFERENCE_DIR)):
            if fn.endswith(".reference"):
                refs[os.path.splitext(fn)[0]] = os.path.join(REFERENCE_DIR, fn)
    except OSError:
        pass
    return refs

def suggest_reference(target_filename, refs):
    """Auto-pick a reference by matching its name against the target filename."""
    stem = os.path.splitext(os.path.basename(target_filename or ""))[0].lower()
    for name in refs:
        if name.lower() in stem:
            return name
    return ""

@app.get("/api/v1/references")
def get_references(target: str = ""):
    refs = list_references()
    return {"references": sorted(refs.keys()), "suggested": suggest_reference(target, refs)}

@app.post("/api/v1/upload")
async def upload_binary(background_tasks: BackgroundTasks, file: UploadFile = File(...), reference: UploadFile = File(None),
                        reference_name: str = Form(""), requested_analyses: str = Form("")):
    file_path = os.path.join(UPLOAD_DIR, file.filename)
    with open(file_path, "wb") as buffer: shutil.copyfileobj(file.file, buffer)
    # Optional reference binary, saved next to the target under the sibling
    # convention <binary-stem>.reference. Plugins that compare a target against
    # a known-good build look for that sibling and fall back to their own
    # default when it is absent. Priority:
    #   1. an explicitly uploaded custom reference, else
    #   2. a reference_name selected from the server-side library, else
    #   3. nothing -> the baked default reference applies.
    ref_path = os.path.join(UPLOAD_DIR, os.path.splitext(file.filename)[0] + ".reference")
    if reference is not None and reference.filename:
        with open(ref_path, "wb") as buffer: shutil.copyfileobj(reference.file, buffer)
        sys_log(f"Upload: custom reference -> {os.path.basename(ref_path)}")
    elif reference_name:
        src = list_references().get(reference_name)
        if src:
            shutil.copyfile(src, ref_path)
            sys_log(f"Upload: reference '{reference_name}' -> {os.path.basename(ref_path)}")
        else:
            sys_log(f"Upload: reference '{reference_name}' not found in library; using baked default")
    analyses = [a.strip() for a in requested_analyses.split(",") if a.strip()]
    binary = _register_binary(file_path, file.filename, analyses)
    sys_log(f"Upload: {file.filename} (sha256 {binary['id'][:12]}..., {binary['format']}/{binary['arch']}) "
            f"for {analyses or 'everything that applies'}")

    # Plan the analyses (nothing requested: everything an installed plugin can
    # do for this binary, plus what those plugins build on), start the plugins
    # the plan needs, and dispatch what can run. NEW_BINARY only announces it.
    plan = _plan_binary(binary, analyses, background_tasks)
    r.publish("xbin:events", json.dumps({"type": "NEW_BINARY", "filename": file.filename, "path": f"/app/uploads/{file.filename}",
                                         "requested_analyses": analyses, "binary_id": binary["id"],
                                         "categories": sorted(plan["categories"])}))
    _advance(binary["id"])
    return {"status": "success", "binary_id": binary["id"], "plan": planner.summary(plan),
            "categories": plan["categories"], "unserved": plan["unserved"]}

@app.get("/api/v1/plugins/{name}/logs")
def get_plugin_logs(name: str, category: str):
    container_name = get_container_name(name, category)
    try:
        res = subprocess.run(["docker", "logs", "--tail", "100", container_name], capture_output=True, text=True, timeout=5)
        return {"logs": res.stdout + res.stderr}
    except Exception as e: return {"logs": f"Error: {e}"}

@app.get("/api/v1/workers/logs")
def get_merged_worker_logs(tail: int = 80):
    """Merged stdout of every running worker container, one interleaved stream.

    Tails each `xbin-worker-*` container with docker's RFC3339 --timestamps and
    sorts lexically (== chronologically), tagging each line with the short worker
    name. This is the "Worker Deep Dive" live view: the richest per-function
    progress (workers print `Result posted for <addr>` etc. to stdout). Every
    subprocess is timeout-guarded and per-container isolated so one wedged
    container/daemon can't blank the whole response.
    """
    tail = max(1, min(tail, 200))
    try:
        ps = subprocess.run(
            ["docker", "ps", "--filter", "name=xbin-worker-", "--filter", "status=running", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=5)
        names = [n for n in ps.stdout.splitlines() if n]
    except Exception as e:
        return {"logs": f"Error listing workers: {e}", "workers": [], "count": 0}
    merged = []
    for cname in names:
        short = cname.replace("xbin-worker-", "")
        try:
            res = subprocess.run(["docker", "logs", "--tail", str(tail), "--timestamps", cname],
                                 capture_output=True, text=True, timeout=5)
            for line in (res.stdout + res.stderr).splitlines():
                ts, _, rest = line.partition(" ")  # RFC3339 prefix sorts chronologically
                merged.append((ts, f"[{short}] {rest}"))
        except Exception as e:
            merged.append(("", f"[{short}] <log error: {e}>"))
    merged.sort(key=lambda x: x[0])
    return {"logs": "\n".join(m[1] for m in merged) or "No worker output yet.",
            "workers": names, "count": len(merged)}

@app.get("/api/v1/plugins/available")
def list_available_plugins():
    cmd = ["docker", "ps", "-a", "--filter", "name=xbin-worker-", "--format", "{{.Names}}|{{.Status}}|{{.State}}"]
    try:
        res_out = subprocess.run(cmd, capture_output=True, text=True).stdout
    except OSError:                     # no docker CLI: plugins are still discoverable
        res_out = ""
    docker_data = {}
    for line in res_out.splitlines():
        name, status, state = line.split("|")
        docker_data[name.replace("xbin-worker-", "")] = {"status": status, "state": state}
    available = []
    health_data = r.hgetall("xbin:worker_health")
    now = time.time()

    # Pick up manifest edits (and newly added out-of-tree plugins) without a
    # restart -- the dashboard polls this endpoint.
    refresh_backend_weights()

    # 1. Discover plugins in PLUGIN_DIRS
    for pdir in PLUGIN_DIRS:
        if not os.path.exists(pdir): continue
        for root, dirs, files in os.walk(pdir):
            if "Dockerfile" in files:
                name = os.path.basename(root)
                category = os.path.basename(os.path.dirname(root))
                available.append(_get_plugin_info(root, name, category, docker_data, health_data, now))

    # 2. Add EXPLICIT_PLUGINS
    for path, category in EXPLICIT_PLUGINS:
        if not os.path.exists(path): continue
        name = os.path.basename(path)
        if os.path.isdir(path):
            if "Dockerfile" in os.listdir(path):
                available.append(_get_plugin_info(path, name, category, docker_data, health_data, now))
        elif path.endswith(".py"):
            # For .py files, we still require a Dockerfile in the same directory if they are to be built
            if "Dockerfile" in os.listdir(os.path.dirname(path)):
                available.append(_get_plugin_info(os.path.dirname(path), name.replace(".py", ""), category, docker_data, health_data, now))

    # 3. Add dynamically connected workers
    active_workers = r.hgetall("xbin:active_workers")
    for w_id, type_info in active_workers.items():
        if ":" in type_info:
            category, name = type_info.split(":", 1)
            # Add if not statically discovered
            if not any(p["name"] == name and p["category"] == category for p in available):
                available.append(_get_plugin_info("", name, category, docker_data, health_data, now))

    # De-duplicate by unique_id (category-name)
    seen = set()
    unique_available = []
    for p in available:
        uid = f"{p['category']}-{p['name']}"
        if uid not in seen:
            unique_available.append(p)
            seen.add(uid)

    # Map each category to its active ranker name (if any is registered).
    # Categories are whatever the installed plugins and the live blackboard say
    # they are -- the core ships no list of known analysis types.
    categories = set(p["category"] for p in unique_available)
    categories.update(blackboard_categories())
    ranker_map = {}
    for cat in sorted(categories):
        ranker_map[cat] = next((p["name"] for p in unique_available if p["category"] == cat and p["is_ranker"]), "Baseline")

    return {"plugins": unique_available, "rankers": ranker_map}

def blackboard_categories():
    """Categories that already have state on the blackboard.

    Keeps a category visible on the dashboard after its producing plugin has
    been stopped or removed, which the old hardcoded category list did by
    accident."""
    cats = set()
    try:
        for key in r.scan_iter("xbin:bb:*", count=500):
            parts = key.split(":")
            if len(parts) >= 4:
                cats.add(parts[2])
    except Exception:
        pass
    return cats

def get_static_plugin_info(root):
    """Try to find the category and name in the source code first."""
    if not os.path.exists(root): return None, None
    files = os.listdir(root) if os.path.isdir(root) else [os.path.basename(root)]
    search_dir = root if os.path.isdir(root) else os.path.dirname(root)
    
    cat = None
    name = None
    for f in files:
        if f.endswith(".py"):
            try:
                with open(os.path.join(search_dir, f), "r") as pf:
                    content = pf.read()
                    import re
                    # Look for category="something" or category='something'
                    cat_match = re.search(r'category=["\']([^"\']+)["\']', content)
                    if cat_match: cat = cat_match.group(1)
                    
                    name_match = re.search(r'name=["\']([^"\']+)["\']', content)
                    if name_match: name = name_match.group(1)
                    
                    if cat and name: return cat, name
            except: pass
    return cat, name

def _get_plugin_info(root, name, category, docker_data, health_data, now):
    # Prioritize category and name found in source code
    static_cat, static_name = get_static_plugin_info(root)
    if static_cat: category = static_cat
    if static_name: name = static_name

    # A manifest is the most explicit source of all, so it wins over both the
    # decorator scan and directory inference.
    manifest = read_manifest(root)
    if manifest.get("category"): category = str(manifest["category"])
    if manifest.get("name"): name = str(manifest["name"])

    unique_id = f"{category}-{name}"

    state_str = r.get(f"xbin:plugin_state:{category}:{name}")
    saved = json.loads(state_str) if state_str else {"status": "STOPPED"}
    status = saved["status"]
    
    # Static discovery: scan the plugin source for decorator metadata so the
    # dashboard can show validator/ranker badges + a display name/description
    # BEFORE the plugin is ever started.
    is_validator = saved.get("is_validator", False)
    is_ranker = saved.get("is_ranker", False)
    display_name = saved.get("display_name", "")
    description = saved.get("description", "")
    files = os.listdir(root) if os.path.isdir(root) else []
    for f in files:
        if not f.endswith(".py"): continue
        try:
            with open(os.path.join(root, f), "r") as pf:
                content = pf.read()
        except: continue
        if "is_validator=True" in content: is_validator = True
        if "is_ranker=True" in content: is_ranker = True
        if not display_name:
            m = re.search(r'display_name\s*=\s*["\']([^"\']+)["\']', content)
            if m: display_name = m.group(1)
        if not description:
            m = re.search(r'description\s*=\s*["\']([^"\']+)["\']', content)
            if m: description = m.group(1)

    if unique_id in docker_data:
        d = docker_data[unique_id]
        status = "RUNNING" if d["state"] == "running" else "CRASHED" if "Exited (0)" not in d["status"] else "STOPPED"
    
    health_status = "UNKNOWN"; last_beat = 0
    for w_id, w_val in health_data.items():
        w_data = json.loads(w_val)
        if w_data.get("backend") == name:
            last_beat = w_data["last_heartbeat"]; health_status = "HEALTHY" if (now - last_beat) < 10 else "DEAD"
            if "is_validator" in w_data: is_validator = w_data["is_validator"]
            if "is_ranker" in w_data: is_ranker = w_data["is_ranker"]
            if w_data.get("display_name"): display_name = w_data["display_name"]
            if w_data.get("description"): description = w_data["description"]

    weight = BACKEND_WEIGHTS.get(name)
    if weight is None:
        weight = DEFAULT_WEIGHT

    return {"name": name, "category": category, "status": status, "health": health_status,
            "last_beat": last_beat, "error": saved.get("error"), "is_validator": is_validator,
            "is_ranker": is_ranker, "display_name": display_name or name, "description": description,
            "weight": weight, "tiers": [str(t) for t in manifest.get("tiers", []) or []],
            "consumes": manifest_consumes(manifest), "accepts": manifest_accepts(manifest),
            "verification": manifest_verification(manifest, name)}

def _plugin_matches(root, name, category):
    static_cat, static_name = get_static_plugin_info(root)
    dir_name = os.path.basename(root)
    dir_cat = os.path.basename(os.path.dirname(root))

    eff_name = static_name if static_name else dir_name
    eff_cat = static_cat if static_cat else dir_cat
    return eff_name == name and eff_cat == category

def get_plugin_path_and_context(name: str, category: str):
    # 1. Check EXPLICIT_PLUGINS first
    for path, p_category in EXPLICIT_PLUGINS:
        static_cat, static_name = get_static_plugin_info(path)
        
        # Determine effective name and category for this explicit path
        eff_name = static_name if static_name else os.path.basename(path).replace(".py", "")
        eff_cat = static_cat if static_cat else p_category
        
        if eff_name == name and eff_cat == category:
            if os.path.isdir(path):
                return path, path
            else:
                return os.path.dirname(path), os.path.dirname(path)

    # 2. Default in-tree plugins build from the plugin directory. The build
    # helper stages that directory and injects the SDK files the Dockerfiles need.
    default_path = os.path.join(DEFAULT_PLUGINS_DIR, category, name)
    if os.path.exists(default_path):
        return default_path, default_path

    # Plugin directories do not have to match the decorator name; discovery scans
    # the source for @xbin.plugin(name=..., category=...) and prefers those.
    for pdir in PLUGIN_DIRS:
        if not os.path.exists(pdir):
            continue
        for root, dirs, files in os.walk(pdir):
            if "Dockerfile" not in files:
                continue
            if _plugin_matches(root, name, category):
                return root, root
        
    # 3. Out-of-tree plugins in PLUGIN_DIRS
    for pdir in PLUGIN_DIRS:
        if pdir == DEFAULT_PLUGINS_DIR: continue
        epath = os.path.join(pdir, category, name)
        if os.path.exists(epath):
            return epath, epath
        # Also check standalone in pdir
        spath = os.path.join(pdir, name)
        if category == "standalone" and os.path.exists(spath):
            return spath, spath
    print(f'plugin directory: {PLUGIN_DIRS}')      
    raise Exception(f"Plugin {category}/{name} not found in any PLUGIN_DIRS or EXPLICIT_PLUGINS")

def _image_exists(image_name: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image_name],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

def bg_start_plugin(name: str, category: str):
    container_name = get_container_name(name, category)
    image_name = f"xbin-plugin-{category}-{name}"
    try:
        p_path, p_context = get_plugin_path_and_context(name, category)

        # Prebuilt plugins (marker file) are built out-of-band by their own
        # build.sh -- typically because the image extends a heavy or licensed
        # base the orchestrator can't build. Reuse the existing image and skip
        # the build entirely; to rebuild, run build.sh again (or docker rmi).
        if os.path.exists(os.path.join(p_path, ".xbin-prebuilt")):
            if not _image_exists(image_name):
                raise Exception(
                    f"{name}/{category} is marked .xbin-prebuilt but image "
                    f"'{image_name}' is missing -- run {p_path}/build.sh first")
            sys_log(f"{image_name} is prebuilt; skipping build.")
        else:
            set_plugin_state(name, category, "BUILDING")
            _build_plugin_image(name, category, image_name, p_path, p_context)

        set_plugin_state(name, category, "STARTING")
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
        manifest = read_manifest(p_path)
        llm_decl = manifest_llm(manifest)
        # A plugin that needs the shared LLM gets it brought up first (a no-op
        # when it is already serving). Failure is logged, not fatal: the plugin
        # still runs, and its LLM calls get a clear error from the gateway.
        if llm_decl and llm_decl["required"]:
            sys_log(f"Preparing the shared LLM for {category}/{name} ...")
            ok, detail = llm.ensure(LLM_CONFIG, CACHE_DIR, log=sys_log)
            sys_log(f"LLM {'ready' if ok else 'NOT ready'} for {category}/{name}: {detail}")
        abs_uploads = os.path.abspath(UPLOAD_DIR)
        # --shm-size: Docker's 64M default is too small for workers that boot an
        # emulator (a system-mode guest backs its RAM with a /dev/shm file). The
        # size is generic policy, overridable per-plugin via the manifest.
        run_cmd = ["docker", "run", "-d", "--name", container_name, "--network", "host",
                   f"--shm-size={manifest_shm_size(manifest)}",
                   "-v", f"{abs_uploads}:/app/uploads"]
        # Plugin-declared cache mounts ([[mounts]] in xbin-plugin.toml): persist
        # a plugin's reusable analysis state across container restarts. The core
        # only creates the host dir and wires the bind-mount; what goes in it is
        # entirely the plugin's business.
        for host_path, container_path in manifest_mounts(manifest, CACHE_DIR):
            _make_world_writable(host_path)
            run_cmd += ["-v", f"{os.path.abspath(host_path)}:{container_path}"]
        # Operator-provided host trees ([[host_mounts]]): mounted at their own
        # path, and the naming variable forwarded, only when the operator set it.
        host_mounts, missing = manifest_host_mounts(manifest)
        for var, path, read_only in host_mounts:
            run_cmd += ["-v", f"{path}:{path}{':ro' if read_only else ''}", "-e", f"{var}={path}"]
        if missing:
            sys_log(f"{category}/{name}: host mounts not configured (set {', '.join(missing)} on the orchestrator)")
        for _var in manifest_env_passthrough(manifest):
            if os.environ.get(_var) is not None:
                run_cmd += ["-e", f"{_var}={os.environ[_var]}"]
        run_cmd += ["-e", "XBIN_ORCHESTRATOR=localhost:50051", "-e", "REDIS_HOST=localhost",
                    "-e", f"XBIN_REST_PORT={REST_PORT}", "-e", "PYTHONUNBUFFERED=1"]
        # What a verifier may spend ([verification] + operator overrides).
        for var, value in verification_env(manifest_verification(manifest, name)).items():
            run_cmd += ["-e", f"{var}={value}"]
        # Every worker can reach the shared LLM gateway; a plugin that declares
        # [llm] env also gets it under the variable names its tool reads.
        for var, value in llm.worker_env(LLM_CONFIG, name, llm_decl, REST_PORT).items():
            run_cmd += ["-e", f"{var}={value}"]
        # Forward opt-in worker tunables (declared by the operator) when set.
        for _var in WORKER_ENV_PASSTHROUGH:
            _val = os.environ.get(_var)
            if _val is not None:
                run_cmd += ["-e", f"{_var}={_val}"]
        run_cmd.append(image_name)
        subprocess.run(run_cmd, check=True, stdout=subprocess.DEVNULL)
    except Exception as e:
        sys_log(f"Fail {name}: {e}"); set_plugin_state(name, category, "ERROR", error=str(e))
        _give_up(f"{category}/{name}", f"could not start: {e}", ("waiting",))

# The packages a plugin build context receives under src/. Located from where
# they are actually imported -- never relative to the working directory, which
# made the injection silently vanish whenever the orchestrator was launched from
# anywhere but the repo root.
_SDK_PACKAGES = ("xbin", "xbin_orchestrator", "libxbin")

def _package_dir(pkg):
    spec = importlib.util.find_spec(pkg)
    if spec is None or not spec.submodule_search_locations:
        return None
    return list(spec.submodule_search_locations)[0]

def _stage_sdk(build_dir):
    """Copy the SDK into ``build_dir/src`` (plus pyproject.toml/README.md, which
    plugins that `pip install .` need) so plugin Dockerfiles can `COPY src`."""
    src_dir = os.path.join(build_dir, "src")
    os.makedirs(src_dir, exist_ok=True)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    for pkg in _SDK_PACKAGES:
        pkg_dir = _package_dir(pkg)
        if not pkg_dir:
            raise Exception(f"Cannot inject the SDK into the plugin build: package '{pkg}' is not importable")
        shutil.copytree(pkg_dir, os.path.join(src_dir, pkg), ignore=ignore, dirs_exist_ok=True)
    # Only a source checkout has these; an installed (non-editable) orchestrator
    # can still build plugins that put src/ on PYTHONPATH instead of installing it.
    for f in ("pyproject.toml", "README.md"):
        path = os.path.join(_REPO_ROOT, f)
        if os.path.exists(path):
            shutil.copy(path, build_dir)
        else:
            sys_log(f"Warning: {f} not found at {_REPO_ROOT}; plugins that `pip install .` the SDK will fail to build")

def _build_plugin_image(name: str, category: str, image_name: str, p_path: str, p_context: str):
        # Stage the plugin directory and inject the xbin SDK into the build context.
        if p_context != ".":
            with tempfile.TemporaryDirectory() as tmp_dir:
                sys_log(f"Building plugin {category}/{name} in {tmp_dir}")
                # Copy everything from the plugin context into the temp dir
                shutil.copytree(p_context, tmp_dir, dirs_exist_ok=True)
                
                # Inject the SDK from the current xbin project
                _stage_sdk(tmp_dir)

                # Build from the temp directory
                dockerfile_path = os.path.join(tmp_dir, "Dockerfile")
                if not os.path.exists(dockerfile_path):
                    raise Exception(f"Dockerfile not found in {p_context}")
                
                subprocess.run(["docker", "build", "--no-cache", "-t", image_name, "-f", dockerfile_path, tmp_dir], check=True, stdout=subprocess.DEVNULL)
        else:
            subprocess.run(["docker", "build", "-t", image_name, "-f", os.path.join(p_path, "Dockerfile"), p_context], check=True, stdout=subprocess.DEVNULL)

@app.post("/api/v1/plugins/{name}/start")
def start_plugin(name: str, category: str, background_tasks: BackgroundTasks):
    background_tasks.add_task(bg_start_plugin, name, category)
    return {"status": "accepted"}

@app.post("/api/v1/plugins/{name}/stop")
def stop_plugin(name: str, category: str):
    container_name = get_container_name(name, category)
    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
    set_plugin_state(name, category, "STOPPED")
    return {"status": "success"}

@app.post("/api/v1/shutdown")
def shutdown_backend():
    sys_log("Backend shutdown requested via API.")
    def kill_server():
        time.sleep(1)
        os._exit(0)
    threading.Thread(target=kill_server).start()
    return {"status": "shutting_down"}

@app.get("/api/v1/binaries")
def get_binaries():
    """Every binary uploaded this session, and which one is current."""
    binaries = [json.loads(v) for v in r.hvals("xbin:binaries")]
    return {"current": r.get("xbin:current_binary"),
            "binaries": sorted(binaries, key=lambda b: b.get("uploaded_at", ""))}

@app.get("/api/v1/plan")
def get_plan(binary_id: str = ""):
    """A binary's analysis plan (default: the current binary's): which plugins
    were chosen and why, where each one is, and refinement progress."""
    binary_id = binary_id or r.get("xbin:current_binary") or ""
    plan = _load_plan(binary_id)
    if plan is None:
        raise HTTPException(status_code=404, detail=f"no plan for binary {binary_id or '(none uploaded)'}")
    plan = dict(plan, summary=planner.summary(plan))
    plan.pop("asked", None)
    return plan

@app.get("/api/v1/functions")
def get_functions(binary_id: str = ""):
    """Everything known about each function of a binary (default: the current
    one), in the standard format only -- see standards.function_view."""
    binary_id = binary_id or r.get("xbin:current_binary") or ""
    binary = _binary(binary_id)
    if binary_id and binary is None:
        raise HTTPException(status_code=404, detail=f"unknown binary {binary_id}")
    boards = {}
    for cat in standards.CATEGORIES:
        board = {}
        for key in r.keys(f"xbin:bb:{cat}:*"):
            raw = r.get(key)
            if raw:
                board[key.split(":", 3)[3]] = json.loads(raw)
        boards[cat] = board
    plan = _load_plan(binary_id)
    return standards.function_view(boards, binary, planner.summary(plan)["verification"] if plan else None)

@app.get("/api/v1/standards")
def get_standards():
    """The standard result formats of the known analysis categories."""
    return standards.describe()

@app.get("/api/v1/blackboard/{analysis_type}/audit")
def get_blackboard_audit(analysis_type: str):
    cat = analysis_type.strip(); audit_key = f"xbin:bb_logs:{cat}"; logs = r.lrange(audit_key, 0, -1)
    return {"logs": "\n".join(logs) if logs else "No history recorded yet."}

def _display_spec(cat, hyp):
    return display.resolve(DISPLAY_SPECS, cat, hyp.get("backend"))

@app.get("/api/v1/blackboard/{analysis_type}/results")
def get_analysis_results(analysis_type: str):
    cat = analysis_type.strip()
    keys = r.keys(f"xbin:bb:{cat}:*")
    results = {}
    for k in keys:
        item = json.loads(r.get(k))
        hyps = item.get("hypotheses") or []
        # A readable one-liner from the producing plugin's declared headline (no
        # LLM call), so the table never has to show a raw payload.
        item["display_summary"] = display.headline(_display_spec(cat, hyps[0]), hyps[0].get("data")) if hyps else ""
        results[k.split(":")[-1]] = item
    return {"results": results}

@app.get("/api/v1/blackboard/{analysis_type}")
def get_blackboard_category(analysis_type: str):
    cat = analysis_type.strip()
    keys = r.keys(f"xbin:bb:{cat}:*")
    results = {}
    for k in keys:
        results[k.split(":")[-1]] = json.loads(r.get(k))
    return {"results": results}

@app.get("/api/v1/blackboard/{analysis_type}/{item_key}")
def get_blackboard_item(analysis_type: str, item_key: str):
    item_key = _canonical_item_key(analysis_type.strip(), item_key)
    cat = analysis_type.strip()
    state_str = r.get(f"xbin:bb:{cat}:{item_key}")
    if not state_str:
        raise HTTPException(status_code=404, detail="Not Found")
    return json.loads(state_str)


@app.get("/api/v1/blackboard/{analysis_type}/{item_key}/summary")
def get_result_summary(analysis_type: str, item_key: str):
    item_key = _canonical_item_key(analysis_type.strip(), item_key)
    """Send the top hypothesis through the LLM endpoint using the prompt its
    producer declared ([display.<category>].prompt). Cached per hypothesis id;
    without a declared prompt, or if the endpoint fails, returns the headline.
    """
    cat = analysis_type.strip()
    state_str = r.get(f"xbin:bb:{cat}:{item_key}")
    if not state_str:
        raise HTTPException(status_code=404)
    state = json.loads(state_str)
    hyps = state.get("hypotheses") or []
    if not hyps:
        return {"summary": ""}
    top = hyps[0]; data = top.get("data"); hyp_id = top.get("id")
    spec = _display_spec(cat, top)
    cache_key = f"xbin:summary:{cat}:{item_key}"
    cached = r.get(cache_key)
    if cached:
        c = json.loads(cached)
        if c.get("hyp_id") == hyp_id:
            return {"summary": c["text"], "cached": True}
    prompt = display.prompt(spec, data)
    if not prompt:
        return {"summary": display.headline(spec, data)}
    try:
        text = llm.complete(prompt, REST_PORT)
        r.set(cache_key, json.dumps({"hyp_id": hyp_id, "text": text}), ex=86400)
        return {"summary": text, "cached": False}
    except Exception as e:
        return {"summary": display.headline(spec, data), "error": str(e)}

@app.get("/api/v1/blackboard/{analysis_type}/{item_key}/display")
def get_item_display(analysis_type: str, item_key: str):
    item_key = _canonical_item_key(analysis_type.strip(), item_key)
    """Everything the details view shows for one item, rendered from the
    producing plugins' [display.<category>] declarations: the headline, and per
    hypothesis its scores, labelled detail fields and verification stamps."""
    cat = analysis_type.strip()
    state_str = r.get(f"xbin:bb:{cat}:{item_key}")
    if not state_str:
        raise HTTPException(status_code=404)
    state = json.loads(state_str)
    hyps = state.get("hypotheses") or []
    stamps = state.get("verifications") or []
    out = []
    for h in hyps:
        spec = _display_spec(cat, h)
        out.append({
            "id": h.get("id"), "backend": h.get("backend"), "producers": h.get("producers", []),
            "score": h.get("score"), "raw_conf": h.get("raw_conf"),
            "details": display.details(spec, h.get("data")),
            "verifications": [v for v in stamps if v.get("target_id") == h.get("id")],
        })
    top_headline = display.headline(_display_spec(cat, hyps[0]), hyps[0].get("data")) if hyps else ""
    return {"item_key": item_key, "category": cat, "status": state.get("status"),
            "headline": top_headline, "hypotheses": out}

@app.get("/api/v1/blackboard/{analysis_type}/{item_key}/consensus")
def get_consensus(analysis_type: str, item_key: str):
    item_key = _canonical_item_key(analysis_type.strip(), item_key)
    state_str = r.get(f"xbin:bb:{analysis_type.strip()}:{item_key}")
    if not state_str: raise HTTPException(status_code=404)
    state = json.loads(state_str); consensus = {"nodes": {}, "edges": {}}
    for hyp in state["hypotheses"]:
        confidence = hyp.get("raw_conf", 1.0); data = hyp["data"]
        if not isinstance(data, dict): continue
        # Every tool that made this claim vouches for its graph, not just the first.
        for backend in hyp.get("producers") or [hyp["backend"]]:
            for node in data.get("nodes", []):
                nid = node["id"]
                if nid not in consensus["nodes"]: consensus["nodes"][nid] = {"label": node.get("label", nid), "vouches": []}
                consensus["nodes"][nid]["vouches"].append({"backend": backend, "confidence": confidence})
            for edge in data.get("edges", []):
                eid = f"{edge['source']}->{edge['target']}"
                if eid not in consensus["edges"]: consensus["edges"][eid] = {"source": edge["source"], "target": edge["target"], "vouches": []}
                consensus["edges"][eid]["vouches"].append({"backend": backend, "confidence": confidence})
    return consensus

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>xbin | Visual Analysis Dashboard</title>
        <!-- No external assets: the page must load fully self-contained over plain
             HTTP from a remote browser (the old Cytoscape CDN was unused/dead). -->
        <script src="https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.26.0/cytoscape.min.js"></script>
        <style>
            :root { --bg: #0b0f1a; --card: #161e2e; --text: #f3f4f6; --accent: #3b82f6; --danger: #ef4444; --success: #10b981; --warning: #f59e0b; --muted: #6b7280; --border: #2d3748; }
            body { font-family: 'Inter', sans-serif; background: var(--bg); color: var(--text); margin: 0; display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
            header { background: var(--card); padding: 1rem 2rem; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; z-index: 100; box-shadow: 0 4px 12px rgba(0,0,0,0.5); }
            .main-layout { display: grid; grid-template-columns: 340px 1fr; flex: 1; overflow: hidden; }
            .sidebar { border-right: 1px solid var(--border); padding: 1.5rem; overflow-y: auto; background: rgba(22, 30, 46, 0.5); }
            .content { padding: 2rem; overflow-y: auto; position: relative; }
            .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.25rem; margin-bottom: 1.5rem; }
            .btn { border: none; padding: 0.5rem 1rem; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 0.8rem; display: flex; align-items: center; gap: 0.5rem; transition: all 0.2s ease; }
            .btn:active { transform: scale(0.92); }
            .btn-primary { background: var(--accent); color: white; }
            .btn-danger { background: rgba(239, 68, 68, 0.1); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.2); }
            .btn-action { padding: 0.3rem 0.6rem; font-size: 0.7rem; }
            .plugin-item { padding: 1rem; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 0.75rem; background: rgba(0,0,0,0.3); position: relative; overflow: hidden; }
            .heartbeat-ping { position: absolute; top: 0; left: 0; width: 4px; height: 100%; background: var(--success); opacity: 0; pointer-events: none; }
            @keyframes pulse-ping { 0% { opacity: 0; } 10% { opacity: 1; box-shadow: 0 0 15px var(--success); } 100% { opacity: 0; } }
            .ping-active { animation: pulse-ping 1.2s ease-out; }
            .badge { padding: 0.2rem 0.5rem; border-radius: 99px; font-size: 0.6rem; font-weight: 800; text-transform: uppercase; }
            .badge-running { background: rgba(16, 185, 129, 0.1); color: var(--success); }
            .badge-validator { background: rgba(139, 92, 246, 0.1); color: #a78bfa; border: 1px solid rgba(139, 92, 246, 0.3); }
            .badge-ranker { background: rgba(59, 130, 246, 0.1); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.3); font-style: italic; }
            .badge-wait { background: rgba(245, 158, 11, 0.1); color: var(--warning); animation: blink 1.5s infinite; }
            @keyframes blink { 50% { opacity: 0.5; } }
            table { width: 100%; border-collapse: collapse; }
            th { text-align: left; padding: 0.8rem; color: var(--muted); font-size: 0.7rem; text-transform: uppercase; border-bottom: 1px solid var(--border); }
            td { padding: 0.8rem; border-bottom: 1px solid var(--border); font-size: 0.85rem; }
            #overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.9); z-index: 900; display: none; backdrop-filter: blur(4px); }
            #modal { position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%); width: 85vw; height: 80vh; background: var(--card); border: 1px solid var(--accent); border-radius: 16px; padding: 2rem; z-index: 1000; display: none; flex-direction: column; box-shadow: 0 0 40px rgba(0,0,0,0.8); }
            .log-box { flex: 1; background: #070a13; padding: 1.5rem; border-radius: 8px; font-family: monospace; font-size: 0.75rem; color: #cbd5e1; overflow-y: auto; border: 1px solid var(--border); white-space: pre-wrap; }
            #cy-container { flex: 1; background: #070a13; border-radius: 8px; border: 1px solid var(--border); margin-top: 1rem; width: 100%; height: 100%; }
            #mem-map-container { background: #070a13; border-radius: 8px; border: 1px solid var(--border); padding: 1rem; margin-top: 1rem; display: none; overflow-x: auto; white-space: nowrap; height: 120px; position: relative; }
            .mem-block { position: absolute; height: 40px; top: 40px; border-radius: 4px; border: 1px solid rgba(255,255,255,0.1); cursor: pointer; transition: all 0.2s; display: flex; align-items: center; justify-content: center; font-size: 0.6rem; color: white; overflow: hidden; }
            .mem-block:hover { transform: translateY(-5px); box-shadow: 0 5px 15px rgba(59, 130, 246, 0.4); z-index: 10; }
            .mem-label { position: absolute; top: 10px; font-size: 0.6rem; color: var(--muted); border-left: 1px solid var(--border); padding-left: 4px; }
            .toast-container { position: fixed; bottom: 2rem; right: 2rem; z-index: 2000; }
            .toast { background: var(--card); border: 1px solid var(--accent); padding: 1rem; border-radius: 8px; box-shadow: 0 10px 20px rgba(0,0,0,0.5); margin-top: 0.5rem; animation: slideIn 0.3s ease; }
            @keyframes slideIn { from { transform: translateX(100%); } to { transform: translateX(0); } }
            @keyframes logo-ripple { 0% { transform: scale(1); opacity: 0.8; } 100% { transform: scale(2.5); opacity: 0; } }
            .logo-orb { position: relative; width: 30px; height: 30px; }
            .logo-ripple { position: absolute; top: 0; left: 0; width: 100%; height: 100%; background: var(--accent); border-radius: 6px; z-index: 1; animation: logo-ripple 2s infinite; }
            .logo-x { position: relative; z-index: 2; background: var(--accent); width: 30px; height: 30px; border-radius: 6px; display: flex; align-items: center; justify-content: center; font-weight: 900; box-shadow: 0 0 15px rgba(59, 130, 246, 0.5); }
        </style>
    </head>
    <body>
        <header>
            <div style="display: flex; align-items: center; gap: 1rem;">
                <div class="logo-orb"><div class="logo-ripple"></div><div class="logo-x">X</div></div>
                <h1 style="margin: 0; font-size: 1.1rem;">xbin <span style="font-weight: 300; color: var(--muted);">Blackboard</span></h1>
            </div>
            <div style="display: flex; gap: 1rem; align-items: center;">
                <button class="btn" style="background: #2d3748;" onclick="showSystemLogs()">System Logs</button>
                <button class="btn" style="background: #2d3748;" onclick="showWorkerLogs()">Worker Deep Dive</button>
                <button class="btn btn-danger btn-action" onclick="clearSession()">Clear Session</button>
                <button class="btn btn-primary btn-action" onclick="bulkAction('start')">Start Fleet</button>
                <button class="btn btn-danger btn-action" onclick="powerOff()">Power Off</button>
                <div id="orc-health" class="badge badge-running">Orchestrator: OK</div>
            </div>
        </header>
        <div class="main-layout">
            <aside class="sidebar">
                <div class="card">
                    <h2>Deploy Analysis</h2>
                    <input type="file" id="f" style="display:none" onchange="document.getElementById('fl').innerText=this.files[0].name; loadReferences(this.files[0].name)">
                    <button class="btn btn-primary" style="width:100%" onclick="document.getElementById('f').click()">📁 <span id="fl">Choose Binary</span></button>
                    <div style="margin-top:1rem;">
                        <label style="font-size:0.7rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em;">Reference Binary <span style="text-transform:none; color:var(--muted)">(server-selected)</span></label>
                        <select id="refsel" onchange="onRefSelChange(this)" style="width:100%; margin-top:0.3rem; padding:0.5rem; background:#0b0f1a; color:var(--text); border:1px solid var(--border); border-radius:8px; font-size:0.8rem;">
                            <option value="">Plugin default</option>
                        </select>
                        <input type="file" id="ref" style="display:none" onchange="onCustomRef(this)">
                        <div id="refl" style="font-size:0.62rem; color:var(--muted); margin-top:0.25rem;"></div>
                    </div>
                    <div style="margin-top:1rem; padding-top:1rem; border-top:1px solid var(--border);">
                        <div style="font-size:0.62rem; color:var(--muted); margin-bottom:0.4rem;">Nothing ticked: every analysis that applies to this binary.</div>
                        <div id="goal-list" style="display:grid; grid-template-columns: 1fr 1fr; gap:0.4rem;"></div>
                    </div>
                    <button class="btn btn-primary" style="width:100%; margin-top:1rem; background:var(--success)" onclick="upload()">🚀 Start Analysis</button>
                    <div id="plan-status" style="margin-top:0.8rem; font-size:0.68rem;"></div>
                </div>
                <div id="plugin-list"></div>
            </aside>
            <main class="content" id="bb-content"></main>
        </div>
        <div id="overlay" onclick="closeModal()"></div>
        <div id="modal">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;">
                <h3 id="modal-title" style="margin:0; color:var(--accent);">Result</h3>
                <div id="modal-legend" style="display:flex; gap:1rem; font-size:0.7rem; color:var(--muted);"></div>
                <div style="display:flex; gap:0.5rem;">
                    <button class="btn btn-primary btn-action" onclick="copyLogs()">📋 Copy</button>
                    <button onclick="closeModal()" class="btn btn-danger btn-action">Close</button>
                </div>
            </div>
            <div id="modal-content" class="log-box"></div>
            <div id="cy-container" style="display:none"></div>
            <div id="mem-map-container" style="display:none"></div>
        </div>
        <div class="toast-container" id="toasts"></div>
        <script>
            let lastHeartbeats = {};
            // ---- Live log tail (shared by System Logs + Worker Deep Dive) ----
            let logTimer = null;
            function stopLiveTail() {
                if (logTimer) { clearInterval(logTimer); logTimer = null; }
                const lg = document.getElementById('modal-legend'); if (lg) lg.innerHTML = '';
            }
            // fetchFn: async () => log-text string ; ms: poll cadence
            function startLiveTail(fetchFn, ms) {
                stopLiveTail();
                const el = document.getElementById('modal-content');
                document.getElementById('modal-legend').innerHTML =
                    '<span style="color:var(--success); animation:blink 1.5s infinite;">● LIVE</span>';
                let first = true;
                const tick = async () => {
                    if (document.getElementById('modal').style.display === 'none') { stopLiveTail(); return; }
                    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
                    try { el.innerText = (await fetchFn()) || 'No output yet.'; }   // innerText: no XSS from log bytes
                    catch (e) { el.innerText = 'Error loading logs: ' + e.message; }
                    if (first || nearBottom) el.scrollTop = el.scrollHeight;        // auto-scroll unless user scrolled up
                    first = false;
                };
                tick();
                logTimer = setInterval(tick, ms);
            }
            const CAT_LABELS = { signature_matching: 'Signature Matching', equation_recovery: 'Equation Recovery', cfg_generation: 'CFG Generation', function_boundary: 'Function Boundaries', symbol_matching: 'Symbol Matching' };
            function catLabel(c) { return CAT_LABELS[c] || c.replace(/_/g,' '); }
            function toast(m) { const t=document.createElement('div'); t.className='toast'; t.innerText=m; document.getElementById('toasts').appendChild(t); setTimeout(()=>t.remove(),3000); }
            async function loadReferences(target) {
                try {
                    const res = await fetch('/api/v1/references?target=' + encodeURIComponent(target||''));
                    const d = await res.json();
                    const sel = document.getElementById('refsel');
                    let html = '<option value="">Plugin default</option>';
                    (d.references||[]).forEach(n => { html += `<option value="${n}">${n}</option>`; });
                    html += '<option value="__custom__">Upload custom file…</option>';
                    sel.innerHTML = html;
                    sel.value = d.suggested || '';
                    document.getElementById('ref').value = '';
                    document.getElementById('refl').innerText = d.suggested ? ('auto-selected: ' + d.suggested) : '';
                } catch(e) {}
            }
            function onRefSelChange(sel) {
                const label = document.getElementById('refl');
                if (sel.value === '__custom__') { document.getElementById('ref').click(); }
                else { document.getElementById('ref').value = ''; label.innerText = sel.value ? ('using: ' + sel.value) : 'using baked default'; }
            }
            function onCustomRef(inp) {
                const label = document.getElementById('refl');
                if (inp.files[0]) { label.innerText = 'custom: ' + inp.files[0].name; }
                else { document.getElementById('refsel').value = ''; label.innerText = 'using baked default'; }
            }
            async function upload() {
                const f = document.getElementById('f').files[0];
                if (!f) { toast('Choose a binary first'); return; }
                const fd=new FormData(); fd.append('file', f);
                const sel = document.getElementById('refsel').value;
                if (sel === '__custom__') {
                    const ref=document.getElementById('ref').files[0];
                    if(ref) fd.append('reference', ref);
                } else if (sel) {
                    fd.append('reference_name', sel);
                }
                const goals=Array.from(document.querySelectorAll('.goal:checked')).map(i=>i.value);
                fd.append('requested_analyses', goals.join(','));
                await fetch('/api/v1/upload', {method:'POST', body:fd}); toast('Binary Announced');
            }
            async function powerOff() {
                if(confirm('Are you sure you want to shut down the xbin orchestrator?')) {
                    toast('Shutting down...');
                    try { await fetch('/api/v1/shutdown', {method:'POST'}); } catch(e) {}
                    setTimeout(() => { document.body.innerHTML = '<div style="display:flex; justify-content:center; align-items:center; height:100vh; font-size:2rem; color:var(--muted);">Backend Offline. You can safely close this tab.</div>'; }, 1000);
                }
            }
            async function clearSession() { if(confirm('Clear all data?')) { await fetch('/api/v1/session/clear', {method:'POST'}); location.reload(); } }
            async function toggle(n,c,s) { const action=s==='RUNNING'?'stop':'start'; await fetch(`/api/v1/plugins/${n}/${action}?category=${c}`, {method:'POST'}); refresh(); }
            async function bulkAction(a, category = null) {
                const res=await fetch('/api/v1/plugins/available'); const data=await res.json();
                const targets = data.plugins.filter(p => {
                    if (category && p.category !== category) return false;
                    if (a === 'start') return !['RUNNING', 'BUILDING', 'STARTING'].includes(p.status);
                    if (a === 'stop') return p.status === 'RUNNING';
                    return false;
                });
                toast(`${a==='start'?'Deploying':'Stopping'} ${targets.length} plugins...`);
                targets.forEach(p => {
                    const url = a === 'start' ? `/api/v1/plugins/${p.name}/start?category=${p.category}` : `/api/v1/plugins/${p.name}/stop?category=${p.category}`;
                    fetch(url, {method:'POST'});
                });
            }
            async function showLogs(n, c="") {
                stopLiveTail();
                document.getElementById('modal-title').innerText=`Logs: ${n}`;
                document.getElementById('cy-container').style.display='none'; document.getElementById('mem-map-container').style.display='none';
                document.getElementById('modal-content').style.display='block'; document.getElementById('overlay').style.display='block'; document.getElementById('modal').style.display='flex';
                const res = await fetch(`/api/v1/plugins/${n}/logs?category=${c}`); const d = await res.json();
                document.getElementById('modal-content').innerText = d.logs || 'No output.';
            }
            function showSystemLogs() {
                document.getElementById('modal-title').innerText='System Logs';
                document.getElementById('cy-container').style.display='none'; document.getElementById('mem-map-container').style.display='none';
                document.getElementById('modal-content').style.display='block';
                document.getElementById('overlay').style.display='block'; document.getElementById('modal').style.display='flex';
                document.getElementById('modal-content').innerText = 'Loading...';
                startLiveTail(async () => {
                    const res = await fetch('/api/v1/system/logs');
                    const d = await res.json();
                    return d.logs;
                }, 2000);
            }
            function showWorkerLogs() {
                document.getElementById('modal-title').innerText='Worker Deep Dive (all containers)';
                document.getElementById('cy-container').style.display='none'; document.getElementById('mem-map-container').style.display='none';
                document.getElementById('modal-content').style.display='block';
                document.getElementById('overlay').style.display='block'; document.getElementById('modal').style.display='flex';
                document.getElementById('modal-content').innerText = 'Loading...';
                startLiveTail(async () => {
                    const res = await fetch('/api/v1/workers/logs?tail=80');
                    const d = await res.json();
                    return d.logs;
                }, 3000);
            }
            function showBlackboardLogs(cat) {
                stopLiveTail();
                document.getElementById('modal-title').innerText=`Audit Trail: ${cat}`;
                document.getElementById('cy-container').style.display='none'; document.getElementById('mem-map-container').style.display='none';
                document.getElementById('modal-legend').innerHTML = ''; document.getElementById('modal-content').style.display='block';
                document.getElementById('overlay').style.display='block'; document.getElementById('modal').style.display='flex';
                fetch(`/api/v1/blackboard/${cat}/audit`).then(r=>r.json()).then(d=>document.getElementById('modal-content').innerText=d.logs || 'No entries.');
            }
            async function showExplanation(cat, item) {
                stopLiveTail();
                document.getElementById('modal-title').innerText = `${catLabel(cat)}: ${item}`;
                document.getElementById('cy-container').style.display='none';
                document.getElementById('mem-map-container').style.display='none';
                document.getElementById('modal-legend').innerHTML = '';
                const content = document.getElementById('modal-content');
                content.style.display='block';
                document.getElementById('overlay').style.display='block';
                document.getElementById('modal').style.display='flex';
                content.innerText = 'Summarizing…';
                try {
                    const res = await fetch(`/api/v1/blackboard/${cat}/${encodeURIComponent(item)}/display`);
                    if (!res.ok) { content.innerText = 'No data.'; return; }
                    const d = await res.json();
                    if (!d.hypotheses || !d.hypotheses.length) { content.innerText = 'No data.'; return; }
                    const lines = [];
                    // Headline: the LLM summary from the producer's declared prompt,
                    // falling back to its declared headline (both via the server).
                    let summary = d.headline || '';
                    try {
                        const sRes = await fetch(`/api/v1/blackboard/${cat}/${encodeURIComponent(item)}/summary`);
                        const sD = await sRes.json();
                        if (sD.summary) summary = sD.summary;
                    } catch (e) {}
                    if (summary) {
                        lines.push('┌─ Summary ' + '─'.repeat(50));
                        lines.push(summary);
                        lines.push('└' + '─'.repeat(59));
                        lines.push('');
                    }
                    d.hypotheses.forEach((h, i) => {
                        lines.push('='.repeat(60));
                        lines.push(`#${i+1}  via ${h.backend}   score=${h.score}   raw_conf=${h.raw_conf}`);
                        const passes = (h.verifications || []).filter(v => v.verdict === 'PASS');
                        if (passes.length) lines.push(`vouched by: ${passes.map(v => v.verifier_name).join(', ')}`);
                        // Labelled fields, as the producing plugin declared them.
                        (h.details || []).forEach(([label, text]) => {
                            const block = text.length > 80 || text.includes('\\n');
                            lines.push(block ? `\\n${label}:\\n${text}` : `${label}: ${text}`);
                        });
                        lines.push('');
                    });
                    content.innerText = lines.join('\\n');
                } catch (e) { content.innerText = `Error: ${e.message}`; }
            }
            async function showConsensus(cat, item) {
                const modal = document.getElementById('modal'); const overlay = document.getElementById('overlay');
                const title = document.getElementById('modal-title'); const content = document.getElementById('modal-content');
                const cyContainer = document.getElementById('cy-container'); const legend = document.getElementById('modal-legend');
                title.innerText = `Consensus CFG: ${item}`; content.style.display = 'none'; legend.innerHTML = '';
                cyContainer.style.display = 'block'; cyContainer.innerHTML = '<div style="color:var(--muted); padding:2rem;">Initialising engine...</div>';
                overlay.style.display = 'block'; modal.style.display = 'flex';
                try {
                    const res = await fetch(`/api/v1/blackboard/${cat}/${encodeURIComponent(item)}/consensus`);
                    const data = await res.json();
                    if (!data.nodes || Object.keys(data.nodes).length === 0) { cyContainer.innerHTML = '<div style="color:var(--danger); padding:2rem;">No data.</div>'; return; }
                    const colors = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#06b6d4', '#f97316'];
                    const backendColors = {}; let colorIdx = 0; const elements = [];
                    for(let id in data.nodes) {
                        const node = data.nodes[id];
                        const avgConf = node.vouches.reduce((a, b) => a + (b.confidence || 0), 0) / node.vouches.length;
                        const nodeData = { id: id, label: `${node.label}\\nConf: ${Math.round(avgConf*100)}%`, avgConf: avgConf };
                        node.vouches.forEach((v, i) => {
                            if (!backendColors[v.backend]) backendColors[v.backend] = colors[colorIdx++ % colors.length];
                            if (i < 6) { nodeData[`pie${i+1}val`] = 100 / node.vouches.length; nodeData[`pie${i+1}col`] = backendColors[v.backend]; }
                        });
                        for(let j=node.vouches.length+1; j<=6; j++) { nodeData[`pie${j}val`] = 0; nodeData[`pie${j}col`] = 'transparent'; }
                        elements.push({ data: nodeData });
                    }
                    legend.innerHTML = Object.keys(backendColors).map(b => `<div style="display:flex; align-items:center; gap:0.3rem;"><div style="width:10px; height:10px; border-radius:2px; background:${backendColors[b]}"></div><span>${b}</span></div>`).join('');
                    for(let id in data.edges) {
                        const edge = data.edges[id];
                        const avgConf = edge.vouches.reduce((a, b) => a + (b.confidence || 0), 0) / edge.vouches.length;
                        elements.push({ data: { id: id, source: edge.source, target: edge.target, avgConf: avgConf } });
                    }
                    cyContainer.innerHTML = '';
                    cytoscape({
                        container: cyContainer, elements: elements,
                        style: [
                            { selector: 'node', style: { 'background-color': '#2d3748', 'label': 'data(label)', 'color': '#fff', 'font-size': '8px', 'text-wrap': 'wrap', 'text-valign': 'center', 'width': (n) => 40 + (n.data('avgConf') * 30), 'height': (n) => 40 + (n.data('avgConf') * 30), 'pie-size': '100%', 'pie-1-background-size': 'data(pie1val)', 'pie-1-background-color': 'data(pie1col)', 'pie-2-background-size': 'data(pie2val)', 'pie-2-background-color': 'data(pie2col)', 'pie-3-background-size': 'data(pie3val)', 'pie-3-background-color': 'data(pie3col)', 'pie-4-background-size': 'data(pie4val)', 'pie-4-background-color': 'data(pie4col)', 'pie-5-background-size': 'data(pie5val)', 'pie-5-background-color': 'data(pie5col)', 'pie-6-background-size': 'data(pie6val)', 'pie-6-background-color': 'data(pie6col)' } },
                            { selector: 'edge', style: { 'width': (e) => 1 + (e.data('avgConf') * 6), 'line-color': '#4a5568', 'target-arrow-color': '#4a5568', 'target-arrow-shape': 'triangle', 'curve-style': 'bezier', 'opacity': 0.7 } }
                        ],
                        layout: { name: 'cose', animate: false }
                    });
                } catch (e) { cyContainer.innerHTML = `<div style="color:var(--danger); padding:2rem;">Error: ${e.message}</div>`; }
            }
            // Deterministic colour per backend name. The dashboard must not know
            // any tool's name, so derive the hue from the string itself: the same
            // backend always gets the same colour, and a newly installed plugin
            // gets a distinct one for free.
            function backendColor(backend) {
                let h = 0;
                for (let i = 0; i < (backend||'').length; i++) h = ((h << 5) - h + backend.charCodeAt(i)) | 0;
                return `hsl(${Math.abs(h) % 360}, 65%, 55%)`;
            }
            function visualizeBoundaries(data) {
                document.getElementById('modal-title').innerText='Function Boundary Map';
                document.getElementById('modal-content').style.display='none'; document.getElementById('cy-container').style.display='none';
                const container = document.getElementById('mem-map-container'); container.style.display = 'block'; container.innerHTML = '';
                document.getElementById('overlay').style.display='block'; document.getElementById('modal').style.display='flex';
                const addresses = Object.keys(data).map(a => parseInt(a, 16)).sort((a,b) => a-b);
                if (addresses.length === 0) return;
                const min = addresses[0]; const max = addresses[addresses.length-1] + (data[hex(addresses[addresses.length-1])].hypotheses[0].data.size || 100);
                const range = max - min; const viewWidth = 1000;
                addresses.forEach(addr => {
                    const func = data[hex(addr)]; const top = func.hypotheses[0]; const meta = top.data;
                    const left = ((addr - min) / range) * viewWidth; const width = (meta.size / range) * viewWidth;
                    const block = document.createElement('div'); block.className = 'mem-block'; block.style.left = `${left}px`; block.style.width = `${Math.max(width, 2)}px`;
                    block.style.background = backendColor(top.backend);
                    block.innerText = meta.name_hint || hex(addr); block.title = `${hex(addr)} - ${meta.end}`;
                    container.appendChild(block);
                    const label = document.createElement('div'); label.className = 'mem-label'; label.style.left = `${left}px`; label.innerText = hex(addr);
                    container.appendChild(label);
                });
            }
            function hex(n) { return '0x' + n.toString(16); }
            function copyLogs() {
                const text = document.getElementById('modal-content').innerText;
                // navigator.clipboard is undefined on non-secure origins (plain HTTP
                // via direct IP), so fall back to a hidden textarea + execCommand.
                if (navigator.clipboard && window.isSecureContext) {
                    navigator.clipboard.writeText(text).then(()=>toast('Copied!'), ()=>fallbackCopy(text));
                } else { fallbackCopy(text); }
            }
            function fallbackCopy(text) {
                const ta = document.createElement('textarea');
                ta.value = text; ta.style.position='fixed'; ta.style.opacity='0';
                document.body.appendChild(ta); ta.focus(); ta.select();
                try { toast(document.execCommand('copy') ? 'Copied!' : 'Copy failed — select manually'); }
                catch(e) { toast('Copy failed — select manually'); }
                document.body.removeChild(ta);
            }
            function closeModal() { stopLiveTail(); document.getElementById('modal').style.display='none'; document.getElementById('overlay').style.display='none'; }
            let collapsedCategories = {};
            function toggleCategory(cat) {
                collapsedCategories[cat] = !collapsedCategories[cat];
                const content = document.getElementById(`cat-content-${cat}`);
                const arrow = document.getElementById(`cat-arrow-${cat}`);
                if (content) content.style.display = collapsedCategories[cat] ? 'none' : 'block';
                if (arrow) arrow.style.transform = collapsedCategories[cat] ? 'rotate(-90deg)' : 'rotate(0deg)';
            }
            
            let isOffline = false;
            // The current binary's plan: each planned tool, where it is, and why.
            async function renderPlan() {
                const el = document.getElementById('plan-status');
                const res = await fetch('/api/v1/plan');
                if (!res.ok) { el.innerHTML = ''; return; }
                const plan = await res.json();
                const esc = t => String(t ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
                const colour = {done:'var(--success)', running:'var(--accent)', dispatched:'var(--accent)', failed:'var(--danger)', skipped:'var(--muted)', waiting:'var(--muted)', reactive:'var(--muted)'};
                const phase = plan.phase === 'refining' ? `refining (round ${plan.round})` : plan.phase;
                let html = `<div style="color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.3rem;">Plan: ${esc(phase)} · ${esc(plan.facts.format)}/${esc(plan.facts.arch)}</div>`;
                for (const [key, st] of Object.entries(plan.steps).sort()) {
                    const why = st.reason || st.detail || '';
                    html += `<div style="display:flex; justify-content:space-between; gap:0.4rem;" title="${esc(why)}"><span style="font-family:monospace; overflow:hidden; text-overflow:ellipsis;">${esc(key)}</span><span style="color:${colour[st.state] || 'var(--text)'}">${esc(st.state)}${st.mode === 'refine' && st.state !== 'done' ? ' (refine)' : ''}</span></div>`;
                }
                for (const [cat, why] of Object.entries(plan.unserved || {})) {
                    html += `<div style="color:var(--muted)">${esc(cat)}: ${esc(why)}</div>`;
                }
                if (el.innerHTML !== html) el.innerHTML = html;
            }
            async function refresh() {
                try {
                    const pRes = await fetch('/api/v1/plugins/available'); 
                    if (isOffline) {
                        location.reload();
                        return;
                    }
                    const pData = await pRes.json();
                    const pluginList = document.getElementById('plugin-list');
                    const cats = {}; pData.plugins.forEach(p => { if(!cats[p.category]) cats[p.category]=[]; cats[p.category].push(p); });
                    let html = '';
                    for(let cat in cats) {
                        const isCollapsed = collapsedCategories[cat];
                        html += `<div style="display:flex; justify-content:space-between; align-items:center; margin:1.5rem 0 0.5rem; cursor:pointer; user-select:none;" onclick="toggleCategory('${cat}')"><div style="font-size:0.7rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.1em; font-weight:700;"><span id="cat-arrow-${cat}" style="display:inline-block; transition:transform 0.2s; transform:${isCollapsed ? 'rotate(-90deg)' : 'rotate(0deg)'};">&#9660;</span> ${catLabel(cat)}</div><div style="display:flex; gap:0.25rem" onclick="event.stopPropagation()"><button class="btn btn-action" onclick="bulkAction('stop', '${cat}')">Stop</button><button class="btn btn-primary btn-action" onclick="bulkAction('start', '${cat}')">Start</button></div></div>`;
                        html += `<div id="cat-content-${cat}" style="display:${isCollapsed ? 'none' : 'block'};">`;
                        cats[cat].forEach(p => {
                            const isNewBeat = p.last_beat > (lastHeartbeats[p.name] || 0);
                            html += `<div class="plugin-item" id="card-${p.name}"><div id="beat-${p.name}" class="heartbeat-ping ${isNewBeat ? 'ping-active' : ''}"></div><div style="display:flex; justify-content:space-between; align-items:start"><div style="flex:1; min-width:0"><div style="font-weight:bold">${p.display_name || p.name}</div><div style="font-size:0.6rem; color:var(--muted); font-family:monospace">${p.name}</div><div style="display:flex; align-items:center; gap:0.3rem; margin-top:0.2rem; flex-wrap:wrap"><div class="badge badge-${p.status==='RUNNING'?'running':p.status==='STOPPED'?'stopped':'error'}">${p.status}</div>${p.is_validator ? '<div class="badge badge-validator">Validator</div>' : ''}${p.is_ranker ? '<div class="badge badge-ranker" style="font-style:normal;">Ranker</div>' : ''}${p.health==='HEALTHY'?'<span style="color:var(--success); font-size:0.6rem; font-weight:bold">READY</span>':''}</div>${p.description ? '<div style="font-size:0.62rem; color:var(--muted); margin-top:0.35rem; line-height:1.3">'+p.description+'</div>' : ''}</div><div style="display:flex; flex-direction:column; gap:0.2rem"><button class="btn btn-action ${p.status==='RUNNING'?'btn-danger':'btn-primary'}" onclick="toggle('${p.name}','${p.category}','${p.status}')">${p.status==='RUNNING'?'Stop':'Start'}</button><button class="btn btn-action" style="background:#2d3748" onclick="showLogs('${p.name}','${p.category}')">Logs</button></div></div>${p.error ? `<div style="font-size:0.6rem; color:var(--danger); margin-top:0.3rem; border-top:1px solid rgba(239,68,68,0.1); padding-top:0.2rem">${p.error}</div>` : ''}</div>`;
                            if (isNewBeat) lastHeartbeats[p.name] = p.last_beat;
                        });
                        html += `</div>`;
                    }
                    if (pluginList.innerHTML !== html) pluginList.innerHTML = html;
                    const bb = document.getElementById('bb-content');
                    const rankers = pData.rankers || {};
                    const categories = [...new Set([...pData.plugins.map(p => p.category), 'signature_matching', 'equation_recovery', 'cfg_generation', 'function_boundary', 'symbol_matching'])];
                    for (let cat of categories) {
                        const res = await fetch(`/api/v1/blackboard/${cat}/results`); const d = await res.json();
                        let catId = `bb-section-${cat}`; let section = document.getElementById(catId);
                        if (Object.keys(d.results).length > 0) {
                            if (!section) { section = document.createElement('div'); section.id = catId; section.className = 'card'; bb.appendChild(section); }
                            const rankerName = rankers[cat] || "Baseline";
                            let tableHtml = `<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;"><div><h2 style="display:inline; margin-right:1rem;">${catLabel(cat)}</h2><div class="badge badge-ranker" style="display:inline; vertical-align:middle;">Ranker: ${rankerName}</div></div><div style="display:flex; gap:0.5rem;"><button class="btn btn-action" onclick="showBlackboardLogs('${cat}')">Audit Trail</button>${cat==='function_boundary'?'<button class="btn btn-primary btn-action" onclick="showExplanation(&quot;function_boundary&quot;,&quot;map&quot;)">View Map</button>':''}</div></div><table><thead><tr><th>${cat==='function_boundary'?'Address':'Item'}</th><th>${cat==='function_boundary'?'End / Size':'Result'}</th><th>Detail</th></tr></thead><tbody>`;
                            for(let k in d.results) {
                                const item = d.results[k]; const top = item.hypotheses[0];
                                // Stamps live on the item, keyed by the hypothesis they target.
                                const passes = (item.verifications || []).filter(v => v.target_id === top.id && v.verdict === 'PASS');
                                const validators = passes.map(v => v.verifier_name);
                                const vCount = validators.length;
                                // The server renders this from the producer's declared headline.
                                let resText = item.display_summary
                                    || ((typeof top.data === 'string') ? top.data : JSON.stringify(top.data || {}).substring(0,40)+'...');
                                resText = String(resText).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
                                const vList = vCount ? `Vouched by: ${validators.join(', ')}` : 'No validations yet';
                                tableHtml += `<tr class="bb-row"><td><code>${k}</code></td><td style="color:var(--accent); font-weight:500;">${vCount ? '<span style="color:var(--success); margin-right:0.3rem;" title="'+vList+'">✓</span>' : ''}${resText}</td><td>${cat==='cfg_generation'?'<button class="btn btn-primary btn-action" onclick="showConsensus(&quot;'+cat+'&quot;,&quot;'+k+'&quot;)">Visual Graph</button> ':''}<button class="btn btn-primary btn-action" onclick="showExplanation('${cat}','${k}')">Details</button> <span style="font-size:0.6rem; color:var(--muted)">via ${top.backend}${vCount ? ` <span style="color:var(--success); cursor:help;" title="${vList}">+${vCount} vouches</span>` : ''} (Score: ${top.score})</span></td></tr>`;
                            }
                            tableHtml += '</tbody></table>';
                            if (section.innerHTML !== tableHtml) { section.innerHTML = tableHtml; section.style.animation = 'glow-pulse 0.5s ease-out'; }
                        }
                    }
                    await renderPlan();
                    const badge = document.getElementById('orc-health');
                    if(badge) { badge.className = 'badge badge-running'; badge.innerText = 'Orchestrator: OK'; }
                } catch(e) {
                    const badge = document.getElementById('orc-health');
                    if(badge) { badge.className = 'badge badge-error'; badge.innerText = 'Backend Offline'; badge.style.background = 'rgba(239, 68, 68, 0.1)'; badge.style.color = 'var(--danger)'; }
                    // If we failed to fetch entirely (e.g. backend dead), show an overlay
                    if(e instanceof TypeError) {
                        isOffline = true;
                        document.body.innerHTML = '<style>@keyframes floatOff { 0% { transform: translateY(0px) rotate(0deg); } 50% { transform: translateY(-15px) rotate(5deg); } 100% { transform: translateY(0px) rotate(0deg); } } @keyframes glowOff { 0% { filter: drop-shadow(0 0 10px rgba(239,68,68,0.2)); } 50% { filter: drop-shadow(0 0 40px rgba(239,68,68,0.7)); } 100% { filter: drop-shadow(0 0 10px rgba(239,68,68,0.2)); } }</style><div style="display:flex; justify-content:center; align-items:center; height:100vh; flex-direction:column; gap:1.5rem; background: radial-gradient(circle at center, #1a0b10 0%, var(--bg) 100%);"><div style="font-size: 7rem; animation: floatOff 4s ease-in-out infinite, glowOff 2s infinite;">🔌</div><div style="font-size:2.5rem; color:var(--danger); font-weight:800; letter-spacing:0.1em; text-transform:uppercase;">Connection Lost</div><div style="font-size:1rem; color:var(--muted); max-width:400px; text-align:center; line-height:1.5;">The xbin Orchestrator has gone offline.<br>Restart the backend process to resume analysis.<br><br><span style="font-size:0.8rem; color:var(--accent); animation: blink 1.5s infinite;">Waiting for connection to return...</span></div></div>';
                    }
                }
            }
            // One checkbox per analysis with a standard format (the server's list, so
            // a new standard shows up here without touching the page).
            async function loadGoals() {
                try {
                    const body = await (await fetch('/api/v1/standards')).json();
                    const list = document.getElementById('goal-list');
                    list.innerHTML = '';
                    for (const [name, spec] of Object.entries(body.categories).sort()) {
                        const label = document.createElement('label');
                        label.style.cssText = 'font-size:0.75rem; display:flex; align-items:center; gap:0.3rem;';
                        label.title = spec.question;
                        const box = document.createElement('input');
                        box.type = 'checkbox'; box.className = 'goal'; box.value = name;
                        label.appendChild(box);
                        label.appendChild(document.createTextNode(' ' + name.replace(/_/g, ' ')));
                        list.appendChild(label);
                    }
                } catch (e) { console.error('standards', e); }
            }
            setInterval(refresh, 2000); refresh(); loadReferences(''); loadGoals();
        </script>
    </body>
    </html>
    """

# ==========================================
# gRPC BLACKBOARD ENGINE
# ==========================================
class XbinOrchestratorServicer(orchestrator_pb2_grpc.OrchestratorServiceServicer):
    def RegisterWorker(self, request, context):
        r.hset("xbin:active_workers", request.worker_id, f"{request.analysis_type}:{request.backend_name}")
        r.hset("xbin:worker_health", request.worker_id, json.dumps({
            "backend": request.backend_name,
            "last_heartbeat": time.time(),
            "message": "Welcome Signal Received",
            "is_validator": request.is_validator,
            "is_ranker": request.is_ranker,
            "display_name": request.display_name,
            "description": request.description
        }))

        # Persist type status in long-term plugin state
        state_key = f"xbin:plugin_state:{request.analysis_type}:{request.backend_name}"
        state = json.loads(r.get(state_key)) if r.exists(state_key) else {"status": "RUNNING"}
        state["is_validator"] = request.is_validator
        state["is_ranker"] = request.is_ranker
        if request.display_name: state["display_name"] = request.display_name
        if request.description: state["description"] = request.description
        r.set(state_key, json.dumps(state))

        type_str = "[VALIDATOR]" if request.is_validator else "[RANKER]" if request.is_ranker else ""
        sys_log(f"Handshake: {request.worker_id} {type_str}")
        # Its part of the open plans is dispatched once it has registered (the
        # SDK subscribes to events before registering, so nothing is missed).
        threading.Thread(target=_worker_joined, daemon=True,
                         args=(request.analysis_type, request.backend_name,
                               request.is_validator, request.is_ranker)).start()
        return orchestrator_pb2.RegisterResponse(success=True)

    def ReportWork(self, request, context):
        key = f"{request.analysis_type.strip()}/{request.backend_name}"
        binary_id, mode, state = request.binary_id, request.mode or "analyze", request.state
        with _plan_lock(binary_id):
            plan = _load_plan(binary_id)
            st = plan and plan["steps"].get(key)
            if not st:
                return orchestrator_pb2.WorkReportResponse(accepted=False)
            st["since"] = time.time()
            if mode == "verify":
                v = st.setdefault("verify", {"round": plan["round"]})
                v["since"] = time.time()
                if state == "running":
                    v["state"] = "running"
                else:
                    outcome = request.outcome or ("event_driven" if request.detail == "unsupported"
                                                  else "failed" if state == "failed" else "complete")
                    try:
                        coverage = json.loads(request.coverage) if request.coverage else None
                    except ValueError:
                        coverage = None
                    planner.record_verification(plan, key, outcome, request.detail, coverage)
            elif state == "running":
                st["state"] = "running" if st["role"] == "producer" else st["state"]
            elif mode == "analyze":
                st.update(state="done" if state == "done" else "failed", detail=request.detail or None)
            elif mode == "refine":
                st["state"] = "done"           # its analysis stands; refining is extra
                if state == "failed" or request.detail == "unsupported":
                    st.update(refines=False, refine_detail=request.detail or None)
            _save_plan(plan)
        if state != "running":
            sys_log(f"Work {state}: {key} {mode}" + (f" [{request.outcome}]" if request.outcome else "")
                    + (f" ({request.detail})" if request.detail else ""))
            threading.Thread(target=_advance, args=(binary_id,), daemon=True).start()
        return orchestrator_pb2.WorkReportResponse(accepted=True)

    def Heartbeat(self, request, context):
        worker_info = r.hget("xbin:active_workers", request.worker_id)
        if worker_info:
            # Merge into the record RegisterWorker wrote rather than replacing it:
            # a bare overwrite dropped the role flags, display name and
            # description the dashboard reads from it.
            raw = r.hget("xbin:worker_health", request.worker_id)
            try:
                health = json.loads(raw) if raw else {}
            except ValueError:
                health = {}
            health.setdefault("backend", worker_info.split(":")[-1])
            health["last_heartbeat"] = time.time()
            health["message"] = request.status_message
            r.hset("xbin:worker_health", request.worker_id, json.dumps(health))
        return orchestrator_pb2.HeartbeatResponse(acknowledged=True)

    def PostResult(self, request, context):
        cat = request.analysis_type.strip()
        weight = BACKEND_WEIGHTS.get(request.backend_name, DEFAULT_WEIGHT)
        timestamp = time.strftime("%H:%M:%S")
        audit_key = f"xbin:bb_logs:{cat}"

        try:
            data = json.loads(request.result_data)
        except ValueError as e:
            return orchestrator_pb2.PostResultResponse(
                accepted=False, current_status="REJECTED", error_message=f"result_data is not JSON: {e}")
        # Known categories have a standard format: canonical item key, checked
        # fields, and a claim that decides which results are the same hypothesis.
        checked = standards.check(cat, request.item_key, data)
        item_key, data, schema_errors = checked
        if schema_errors:
            problem = f"{cat}/{request.item_key} from {request.backend_name}: " + "; ".join(schema_errors)
            if SCHEMA_MODE == "strict":
                sys_log(f"Rejected result (format): {problem}")
                return orchestrator_pb2.PostResultResponse(
                    accepted=False, current_status="REJECTED",
                    error_message=f"breaks the {cat} result format: " + "; ".join(schema_errors))
            sys_log(f"Result breaks format (accepted, XBIN_SCHEMA_MODE=warn): {problem}")
        bb_key = f"xbin:bb:{cat}:{item_key}"
        hyp_id = standards.hypothesis_id(cat, data, item_key)
        digest = evidence.payload_digest(data)
        # Which binary this is about: the SDK sends the id of the binary its
        # worker is handling; otherwise assume the current upload.
        binary_id = getattr(request, "binary_id", "") or r.get("xbin:current_binary") or ""
        binary = _binary(binary_id) or {}
        claim_version = standards.claim_version(cat)

        with _item_lock(bb_key):
            state = json.loads(r.get(bb_key)) if r.exists(bb_key) else _new_item()
            state.setdefault("verifications", [])
            before, binary_changed = _top_fact(state), False
            # The board holds one binary's answer per item: a result about a
            # later upload supersedes the old item instead of competing with
            # claims about other code. A late result about an *earlier* upload
            # is stale and must not undo that.
            if binary_id and state.get("binary_id") and state["binary_id"] != binary_id:
                held = _binary(state["binary_id"]) or {}
                if held.get("seq", 0) > binary.get("seq", 0):
                    sys_log(f"Rejected stale result: {request.backend_name} -> {cat}/{item_key} is about "
                            f"{binary_id[:12]}, item now describes {state['binary_id'][:12]}")
                    return orchestrator_pb2.PostResultResponse(
                        accepted=False, current_status="STALE",
                        error_message=f"stale: {cat}/{item_key} now describes a later binary")
                sys_log(f"{cat}/{item_key}: results for binary {state['binary_id'][:12]} superseded by {binary_id[:12]}")
                state, binary_changed = _new_item(), True
            # Hypothesis identity changed with the standard (e.g. a claim that
            # used to normalize away a distinction): old ids and the stamps on
            # them no longer mean what they meant. Start the item over.
            if state.get("hypotheses") and state.get("claim_version", 1) != claim_version:
                sys_log(f"{cat}/{item_key}: claim identity changed (v{state.get('claim_version', 1)} -> "
                        f"v{claim_version}); earlier hypotheses and stamps dropped")
                state = _new_item()
            state["claim_version"] = claim_version
            if binary_id:
                state["binary_id"] = binary_id
                state["context_id"] = binary.get("context_id") or state.get("context_id") or ""

            # Deduplication: Check if this data already exists as a hypothesis
            existing = next((h for h in state["hypotheses"] if h.get("id") == hyp_id), None)
            contribution = round(request.confidence * weight, 3)
            payload_changed = False
            if existing:
                # Same claim from another tool: corroboration. Each producer's
                # weighted confidence is kept (`support`); each distinct
                # payload is kept under its digest (`payloads`) with a pointer
                # from each producer to its latest (`producer_payload`), so a
                # check of one producer's types or programs never stands for
                # another's. The score combines the support -- unless a ranker
                # has set it; `base_score` always holds the producers' own.
                _migrate_payloads(existing)
                producers = existing.setdefault("producers", [])
                support = existing.setdefault("support", {existing.get("backend"): existing.get("score", 0)})
                support[request.backend_name] = max(support.get(request.backend_name) or 0, contribution)
                joined = request.backend_name not in producers
                if joined:
                    producers.append(request.backend_name)
                    sys_log(f"Corroborated: {request.backend_name} agrees on {cat}/{item_key} ({', '.join(producers)})")
                previous = existing["producer_payload"].get(request.backend_name)
                payload_changed = previous != digest
                if payload_changed:
                    entry = existing["payloads"].setdefault(digest, {"data": data, "producers": []})
                    if request.backend_name not in entry["producers"]:
                        entry["producers"].append(request.backend_name)
                    if previous and previous in existing["payloads"]:
                        old = existing["payloads"][previous]
                        old["producers"] = [p for p in old["producers"] if p != request.backend_name]
                        old.setdefault("superseded_by", {})[request.backend_name] = digest
                        sys_log(f"{request.backend_name} revised its payload for {cat}/{item_key} ({previous[:8]} -> {digest[:8]})")
                    existing["producer_payload"][request.backend_name] = digest
                existing["base_score"] = _corroborated(support)
                if not existing.get("ranked"):
                    existing["score"] = existing["base_score"]
                if joined or payload_changed:
                    state["revision"] = state.get("revision", 0) + 1
                new_hyp = existing
            else:
                payload_changed = True
                new_hyp = {
                    "id": hyp_id,
                    "data": data,
                    "score": contribution,
                    "base_score": contribution,
                    "raw_conf": round(request.confidence, 3),
                    "backend": request.backend_name,
                    "producers": [request.backend_name],
                    "support": {request.backend_name: contribution},
                    "payloads": {digest: {"data": data, "producers": [request.backend_name]}},
                    "producer_payload": {request.backend_name: digest},
                    "selected_payload": digest,
                }
                if schema_errors:
                    new_hyp["schema_errors"] = schema_errors
                if checked.warnings:
                    new_hyp["schema_warnings"] = checked.warnings
                state["hypotheses"].append(new_hyp)
                state["revision"] = state.get("revision", 0) + 1
                log_entry = f"[{timestamp}] {request.backend_name} -> {item_key} (New Hypothesis)"
                r.lpush(audit_key, log_entry); r.ltrim(audit_key, 0, 4999)
                sys_log(f"Result: {request.backend_name} -> {cat}/{item_key} = {_result_preview(data)} (conf {round(request.confidence, 3)})")

            # Re-sort hypotheses by score (rankers / initial scores set the ordering)
            state["hypotheses"] = sorted(state["hypotheses"], key=lambda x: x["score"], reverse=True)
            status = _consensus_status(state["hypotheses"], cat)
            state["status"] = status
            r.set(bb_key, json.dumps(state))

            # Published under the lock so events for one item go out in write order.
            r.publish("xbin:events", json.dumps({
                "type": "BLACKBOARD_UPDATE",
                "analysis_type": cat,
                "item_key": item_key,
                "new_hypothesis": new_hyp,
                "top_hypothesis": state["hypotheses"][0],
                "status": status,
                "binary_id": state.get("binary_id", ""),
                "context_id": state.get("context_id", ""),
                "revision": state.get("revision", 0),
                "payload_digest": digest,
                "payload_changed": payload_changed,
                "producer": request.backend_name,
            }))
        _after_change(cat, item_key, before, _top_fact(state), binary_changed)
        return orchestrator_pb2.PostResultResponse(accepted=True, current_status=status)

    def SubmitVerification(self, request, context):
        cat = request.analysis_type.strip()
        item_key = _canonical_item_key(cat, request.item_key)
        bb_key = f"xbin:bb:{cat}:{item_key}"
        timestamp_str = time.strftime("%H:%M:%S")
        audit_key = f"xbin:bb_logs:{cat}"
        Resp = orchestrator_pb2.SubmitVerificationResponse

        target_id = (request.target_id or "").strip()
        if not target_id or target_id.upper() == "TOP":
            return Resp(accepted=False,
                        error_message="Explicit target_id required; aliases like 'TOP' are not permitted.")

        verdict = (request.verdict or "").strip().upper()
        if verdict not in evidence.VERDICTS:
            return Resp(accepted=False,
                        error_message=f"Invalid verdict '{request.verdict}'. Must be PASS, FAIL, or ABSTAIN.")

        receipt, problems = evidence.parse_receipt(request.evidence)
        if problems:
            return Resp(accepted=False, error_message="malformed receipt: " + "; ".join(problems))
        binary_id = (request.binary_id or "").strip()
        context_id = (request.context_id or "").strip()
        payload = (request.payload_digest or "").strip()

        with _item_lock(bb_key):
            if not r.exists(bb_key):
                return Resp(accepted=False, error_message=f"Item '{item_key}' not found on blackboard.")

            state = json.loads(r.get(bb_key))
            target_hyp = next((h for h in state.get("hypotheses", []) if h.get("id") == target_id), None)
            if not target_hyp:
                return Resp(accepted=False, error_message=f"Target hypothesis ID '{target_id}' not found.")
            _migrate_payloads(target_hyp)

            # A check is bound to what it was created for. If the item now
            # describes another binary or interpretation, or the payload it
            # checked is not on this hypothesis, the result is stale: say so
            # instead of attaching it to something it never examined.
            stale = None
            if binary_id and state.get("binary_id") and state["binary_id"] != binary_id:
                stale = f"item now describes binary {state['binary_id'][:12]}, check was for {binary_id[:12]}"
            elif context_id and state.get("context_id") and state["context_id"] != context_id:
                stale = "item's analysis context changed since the check was created"
            elif payload and payload not in target_hyp.get("payloads", {}):
                stale = f"payload {payload[:12]} is not one of hypothesis {target_id}'s payloads"
            if stale:
                sys_log(f"Rejected stale stamp: {request.backend_name} -> {cat}/{item_key} {target_id}: {stale}")
                return Resp(accepted=False, stale=True, error_message=f"stale: {stale}")
            if receipt:
                bad = evidence.subject_problems(receipt, category=cat, item_key=item_key,
                                                hypothesis_id=target_id, binary_id=binary_id or state.get("binary_id"))
                if bad:
                    return Resp(accepted=False, error_message="; ".join(bad))

            legacy = not (binary_id and receipt)
            check_key = None if legacy else evidence.check_identity(
                binary_id=binary_id, context_id=context_id or state.get("context_id", ""), category=cat,
                item_key=item_key, hypothesis_id=target_id, payload_digest=payload, receipt=receipt,
                verifier=request.backend_name)
            verifications = state.setdefault("verifications", [])
            earlier = next((v for v in verifications if check_key and v.get("check_key") == check_key
                            and not v.get("inconsistent_with")), None)
            if earlier and earlier.get("verdict") == verdict:
                # Same check, same answer: an echo, not a new vote.
                return Resp(accepted=True, duplicate=True)

            conf_val = round(float(request.confidence), 3) if request.HasField("confidence") else None
            stamp = {
                "stamp_id": f"stamp_{uuid.uuid4().hex[:12]}",
                "target_id": target_id,
                "verifier_name": request.backend_name,
                "verifier_version": request.verifier_version or "1.0",
                "verdict": verdict,
                "confidence": conf_val,
                "evidence": request.evidence if request.evidence else None,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "binary_id": binary_id or None,
                "context_id": context_id or (state.get("context_id") if binary_id else None),
                "payload_digest": payload or None,
                "check_key": check_key,
                "legacy": legacy,
                "item_revision": state.get("revision", 0),
            }
            if receipt:
                stamp["receipt"] = receipt
            if earlier:
                # The same check came back with a different answer: keep both,
                # flag the verifier's inconsistency, count neither.
                earlier["inconsistent"] = True
                stamp["inconsistent"] = True
                stamp["inconsistent_with"] = earlier["stamp_id"]
                sys_log(f"Inconsistent verifier: {request.backend_name} gave {earlier['verdict']} then {verdict} "
                        f"for the same check on {cat}/{item_key} {target_id}")
            verifications.append(stamp)
            if receipt:
                _record_dependencies(bb_key, stamp)
            state["revision"] = state.get("revision", 0) + 1
            # Scores and order are the rankers' business: a stamp changes neither.
            r.set(bb_key, json.dumps(state))

            what = f"{receipt['check_id']}: {receipt['property']}" if receipt else "legacy"
            r.lpush(audit_key, f"[{timestamp_str}] {request.backend_name} STAMPED {item_key} ({target_id}: {verdict}, {what})")
            r.ltrim(audit_key, 0, 4999)
            sys_log(f"Verification Stamp: {request.backend_name} v{request.verifier_version or '1.0'} -> "
                    f"{cat}/{item_key} target {target_id} = {verdict} ({what})")

            r.publish("xbin:events", json.dumps({
                "type": "BLACKBOARD_UPDATE",
                "analysis_type": cat,
                "item_key": item_key,
                "verification_stamp": {k: v for k, v in stamp.items() if k != "evidence"},
                "top_hypothesis": state["hypotheses"][0] if state.get("hypotheses") else None,
                "status": state.get("status", "RESOLVED"),
                "is_verification": True,
                "binary_id": state.get("binary_id", ""),
                "context_id": state.get("context_id", ""),
                "revision": state["revision"],
            }))

        return Resp(accepted=True, error_message="")

    def UpdateRank(self, request, context):
        cat = request.analysis_type.strip()
        item_key = _canonical_item_key(cat, request.item_key)
        bb_key = f"xbin:bb:{cat}:{item_key}"
        Resp = orchestrator_pb2.UpdateRankResponse
        with _item_lock(bb_key):
            if not r.exists(bb_key):
                return Resp(accepted=False, error_message=f"Item '{item_key}' not found on blackboard.")

            state = json.loads(r.get(bb_key))
            target_hyp = next((h for h in state["hypotheses"] if h.get("id") == request.target_hypothesis_id), None)
            if not target_hyp:
                return Resp(accepted=False, error_message=f"Target hypothesis ID '{request.target_hypothesis_id}' not found.")
            _migrate_payloads(target_hyp)

            # A rank is computed from one revision of one binary's item. If the
            # item has moved on, the computation is stale; the ranker sees the
            # newer revision's event and computes again.
            stale = None
            if request.binary_id and state.get("binary_id") and state["binary_id"] != request.binary_id:
                stale = f"item now describes binary {state['binary_id'][:12]}"
            elif request.context_id and state.get("context_id") and state["context_id"] != request.context_id:
                stale = "item's analysis context changed"
            elif request.HasField("expected_revision") and request.expected_revision != state.get("revision", 0):
                stale = f"ranked revision {request.expected_revision}, item is at {state.get('revision', 0)}"
            elif request.selected_payload and request.selected_payload not in target_hyp.get("payloads", {}):
                stale = f"payload {request.selected_payload[:12]} is not on hypothesis {target_hyp['id']}"
            if stale:
                sys_log(f"Rejected stale rank: {request.backend_name} -> {cat}/{item_key}: {stale}")
                return Resp(accepted=False, stale=True, error_message=f"stale: {stale}")

            before = _top_fact(state)
            target_hyp["score"] = round(request.new_score, 3)
            target_hyp["ranked"] = request.backend_name   # corroboration no longer rescores it
            if request.selected_payload and request.selected_payload != target_hyp.get("selected_payload"):
                target_hyp["selected_payload"] = request.selected_payload
                target_hyp["data"] = target_hyp["payloads"][request.selected_payload]["data"]
                sys_log(f"Payload selected [{cat}]: {item_key}/{target_hyp['id']} serves {request.selected_payload[:12]} via {request.backend_name}")
            if request.basis:
                try:
                    target_hyp["rank_basis"] = json.loads(request.basis)
                except ValueError:
                    target_hyp["rank_basis"] = {"note": request.basis}
            state["hypotheses"] = sorted(state["hypotheses"], key=lambda x: x["score"], reverse=True)
            status = _consensus_status(state["hypotheses"], cat)
            state["status"] = status
            # A rank does not bump the revision: a ranker setting several
            # scores from one reading stays valid until the content changes.
            r.set(bb_key, json.dumps(state))

            sys_log(f"Rank Update [{cat}]: {item_key} via {request.backend_name}")
            r.publish("xbin:events", json.dumps({
                "type": "BLACKBOARD_UPDATE",
                "analysis_type": cat,
                "item_key": item_key,
                "new_hypothesis": target_hyp,
                "top_hypothesis": state["hypotheses"][0],
                "status": status,
                "is_rank_update": True,
                "binary_id": state.get("binary_id", ""),
                "context_id": state.get("context_id", ""),
                "revision": state.get("revision", 0),
            }))
        _after_change(cat, item_key, before, _top_fact(state))
        return Resp(accepted=True)

def is_port_in_use(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(('localhost', port)) == 0

def main():
    parser = argparse.ArgumentParser(description="xbin Orchestrator")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the dashboard in a browser.")
    parser.add_argument("--plugin-dir", action="append", default=[], help="Path to an external directory containing custom plugins (can be used multiple times).")
    parser.add_argument("--plugin", action="append", default=[], help="Path to an individual plugin file (.py) or directory (containing a Dockerfile).")
    parser.add_argument("--rest-port", type=int, default=None, help="REST API and dashboard port (default: $XBIN_REST_PORT or 8000).")
    argcomplete.autocomplete(parser)
    args = parser.parse_args()
    global REST_PORT
    if args.rest_port:
        REST_PORT = args.rest_port
        os.environ["XBIN_REST_PORT"] = str(REST_PORT)   # for anything that reads it later
    
    global PLUGIN_DIRS, EXPLICIT_PLUGINS
    for pd in args.plugin_dir:
        PLUGIN_DIRS.append(os.path.abspath(pd))
    for p in args.plugin:
        if ":" in p:
            path, category = p.rsplit(":", 1)
        else:
            path = p
            # Infer category from parent directory if not provided
            category = os.path.basename(os.path.dirname(os.path.abspath(path)))
        EXPLICIT_PLUGINS.append((os.path.abspath(path), category))

    # Load consensus weights from the plugin manifests now that every plugin
    # dir (in-tree and out-of-tree) is known.
    refresh_backend_weights()

    # Refuse to start if another orchestrator already holds our ports. The next
    # two lines are destructive -- cleanup_stale_plugins() removes every
    # xbin-worker-* container and flushdb() wipes the blackboard -- and they run
    # before the ports are bound. Without this check a second launch (a stray
    # `pytest`, a forgotten second terminal) destroys the running instance's
    # fleet and results, then dies on the port bind having explained nothing.
    if _port_in_use(REST_PORT) or _port_in_use(_grpc_port_number()):
        print(f"[x] An orchestrator is already listening on :{REST_PORT}/:{_grpc_port_number()}.\n"
              f"    Refusing to start: continuing would flush its blackboard and remove its workers.\n"
              f"    Stop it first, or point this one elsewhere.", file=sys.stderr)
        sys.exit(1)

    ensure_redis(); cleanup_stale_plugins(); r.flushdb()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
    orchestrator_pb2_grpc.add_OrchestratorServiceServicer_to_server(XbinOrchestratorServicer(), server)
    server.add_insecure_port(GRPC_PORT); server.start()
    threading.Thread(target=_plan_watchdog, daemon=True).start()
    sys_log("xbin Multi-Analysis Engine Online")
    
    # Only open browser if the flag isn't set
    if not args.no_browser:
        def open_browser():
            time.sleep(1) # Give Uvicorn a moment to bind
            print(f"[*] Opening dashboard at http://localhost:{REST_PORT} ...")
            webbrowser.open(f"http://localhost:{REST_PORT}")
            
        threading.Thread(target=open_browser, daemon=True).start()
        
    uvicorn.run(app, host="0.0.0.0", port=REST_PORT, log_level="warning")

if __name__ == '__main__':
    main()

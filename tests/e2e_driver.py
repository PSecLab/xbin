#!/usr/bin/env python3
"""Full-stack end-to-end driver for xbin.

Boots (or attaches to) the orchestrator, starts the plugin containers via the
REST API, waits for them to become RUNNING+HEALTHY, uploads a firmware binary,
polls the blackboard until the expected categories populate, then prints a rich
per-function summary. Exits nonzero on any failure (plugin crash, empty result
category, timeout).

Tiers are NOT defined here. Each plugin declares which tiers it belongs to in
its `xbin-plugin.toml`, and this driver derives the rest:

  tier names       union of every plugin's `tiers`
  a tier's fleet   the plugins declaring that tier
  required cats    the categories of those plugins
  result timeout   the max of their `e2e_timeout` values

So adding a plugin to a tier is a one-line manifest edit, and a deployment with
entirely different tools gets working tiers for free.

Usage:
  python tests/e2e_driver.py --tier smoke         # boot orchestrator, run, tear down
  python tests/e2e_driver.py --tier full --attach # use an already-running orchestrator
  python tests/e2e_driver.py --list-tiers         # show what the manifests define

This module is also imported by tests/conftest.py (for wait_for_ready) and
tests/test_e2e_pipeline.py (run_tier), so keep the importable API stable.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))

try:
    from xbin_orchestrator.plugin_manifest import iter_plugin_dirs, read_manifest
except ImportError:  # running from a checkout without the package importable
    sys.path.insert(0, os.path.join(REPO_ROOT, "src", "xbin_orchestrator"))
    from plugin_manifest import iter_plugin_dirs, read_manifest

GRPC_PORT = 50051
REST_PORT = 8000
REST_BASE = f"http://localhost:{REST_PORT}"

PLUGINS_DIR = os.environ.get("XBIN_PLUGINS_DIR") or os.path.join(REPO_ROOT, "plugins")

# Default per-plugin contribution to a tier's result timeout, when a manifest
# declares tier membership but no e2e_timeout.
DEFAULT_E2E_TIMEOUT = 1800

# Sidecar suffixes the upload convention creates next to a target; never a
# candidate for "the binary to analyze".
_SIDECAR_SUFFIXES = (".reference", ".fidb", ".bndb", ".setup_end", ".fw.bin", ".funcs", ".log")


def build_tiers(plugins_dir: str = PLUGINS_DIR) -> dict:
    """Derive the tier table from the installed plugins' manifests."""
    tiers: dict = {}
    for root in iter_plugin_dirs([plugins_dir]):
        manifest = read_manifest(root)
        name = manifest.get("name")
        category = manifest.get("category")
        declared = manifest.get("tiers") or []
        if not name or not category or not declared:
            continue
        timeout = manifest.get("e2e_timeout", DEFAULT_E2E_TIMEOUT)
        for tier in declared:
            cfg = tiers.setdefault(str(tier), {"plugins": [], "require": set(), "result_timeout": 0})
            cfg["plugins"].append((str(name), str(category)))
            cfg["require"].add(str(category))
            try:
                cfg["result_timeout"] = max(cfg["result_timeout"], int(timeout))
            except (TypeError, ValueError):
                cfg["result_timeout"] = max(cfg["result_timeout"], DEFAULT_E2E_TIMEOUT)
    for cfg in tiers.values():
        # Sorted for a deterministic start order; the fleet is waited on as a
        # whole afterwards, so the order itself carries no meaning.
        cfg["plugins"].sort(key=lambda p: (p[1], p[0]))
        cfg["require"] = sorted(cfg["require"])
        cfg["requested"] = ",".join(cfg["require"])
    return tiers


TIERS = build_tiers()


def _discover_test_binary() -> str:
    """Pick a target from uploads/ when XBIN_TEST_BINARY is not set.

    Plugins that need particular test firmware stage it into uploads/ with their
    own stage.sh, so the driver does not need to know where any tool's fixtures
    come from."""
    env = os.environ.get("XBIN_TEST_BINARY")
    if env:
        return env
    uploads = os.path.join(REPO_ROOT, "uploads")
    if os.path.isdir(uploads):
        candidates = sorted(
            os.path.join(uploads, f) for f in os.listdir(uploads)
            if not f.startswith(".")
            and os.path.isfile(os.path.join(uploads, f))
            and not f.endswith(_SIDECAR_SUFFIXES)
        )
        if candidates:
            return candidates[0]
    return os.path.join(uploads, "<stage a target first>")


DEFAULT_BINARY = _discover_test_binary()


# --------------------------------------------------------------------------- #
# Small logging helpers
# --------------------------------------------------------------------------- #
def _ts() -> str:
    return time.strftime("%H:%M:%S")


def log(msg: str) -> None:
    print(f"[{_ts()}] {msg}", flush=True)


# --------------------------------------------------------------------------- #
# Readiness (shared with tests/conftest.py)
# --------------------------------------------------------------------------- #
def _port_open(port: int, host: str = "localhost") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _http_ok(url: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def wait_for_ready(timeout: float = 30.0, rest_base: str = REST_BASE) -> bool:
    """Block until the orchestrator's gRPC port is open AND REST /health is 200.

    Returns True on success, False on timeout. This is the single readiness gate
    used by both the driver and the pytest conftest (replacing the old sleep(2)).
    """
    deadline = time.time() + timeout
    health = f"{rest_base}/api/v1/health"
    while time.time() < deadline:
        if _port_open(GRPC_PORT) and _http_ok(health):
            return True
        time.sleep(0.25)
    return False


# --------------------------------------------------------------------------- #
# REST client (uses requests when available, falls back to urllib)
# --------------------------------------------------------------------------- #
class XbinClient:
    def __init__(self, base: str = REST_BASE):
        self.base = base.rstrip("/")
        try:
            import requests  # noqa: F401
            self._requests = __import__("requests")
        except Exception:
            self._requests = None

    def _get(self, path: str, timeout: float = 10.0):
        url = f"{self.base}{path}"
        if self._requests:
            return self._requests.get(url, timeout=timeout).json()
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode())

    def _post(self, path: str, timeout: float = 30.0):
        url = f"{self.base}{path}"
        if self._requests:
            return self._requests.post(url, timeout=timeout).json()
        req = urllib.request.Request(url, data=b"", method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())

    # --- endpoints ---
    def available(self):
        return self._get("/api/v1/plugins/available")

    def start_plugin(self, name: str, category: str):
        return self._post(f"/api/v1/plugins/{name}/start?category={category}")

    def stop_plugin(self, name: str, category: str):
        return self._post(f"/api/v1/plugins/{name}/stop?category={category}")

    def plugin_logs(self, name: str, category: str):
        return self._get(f"/api/v1/plugins/{name}/logs?category={category}").get("logs", "")

    def system_logs(self):
        return self._get("/api/v1/system/logs").get("logs", "")

    def results(self, category: str):
        return self._get(f"/api/v1/blackboard/{category}/results").get("results", {})

    def audit(self, category: str):
        return self._get(f"/api/v1/blackboard/{category}/audit").get("logs", "")

    def upload(self, binary_path: str, requested: str, reference: str | None = None):
        """POST /api/v1/upload (multipart). Requires `requests`."""
        if not self._requests:
            raise RuntimeError("uploading requires the `requests` package (pip install -e .)")
        files = {"file": (os.path.basename(binary_path), open(binary_path, "rb"))}
        if reference:
            files["reference"] = (os.path.basename(reference), open(reference, "rb"))
        data = {"requested_analyses": requested}
        try:
            resp = self._requests.post(f"{self.base}/api/v1/upload", files=files, data=data, timeout=120)
            return resp.json()
        finally:
            for f in files.values():
                try:
                    f[1].close()
                except Exception:
                    pass


# --------------------------------------------------------------------------- #
# Orchestrator lifecycle
# --------------------------------------------------------------------------- #
def boot_orchestrator(log_path: str | None = None):
    """Start `python -m xbin_orchestrator.main --no-browser` from the repo root.

    Returns the Popen. Caller is responsible for terminate() unless attaching.
    """
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [os.path.join(REPO_ROOT, "src"), os.path.join(REPO_ROOT, "src", "xbin_orchestrator")]
        + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else [])
    )
    out = open(log_path, "w") if log_path else subprocess.DEVNULL
    log(f"booting orchestrator (log: {log_path or 'DEVNULL'}) ...")
    proc = subprocess.Popen(
        [sys.executable, "-m", "xbin_orchestrator.main", "--no-browser"],
        cwd=REPO_ROOT, env=env, stdout=out, stderr=subprocess.STDOUT,
    )
    return proc


# --------------------------------------------------------------------------- #
# Plugin fleet management
# --------------------------------------------------------------------------- #
def _plugin_state(client: XbinClient, name: str, category: str):
    for p in client.available().get("plugins", []):
        if p.get("name") == name and p.get("category") == category:
            return p
    return None


def dump_logs(client: XbinClient, name: str, category: str):
    log(f"---- container logs: {name}/{category} ----")
    try:
        print(client.plugin_logs(name, category)[-4000:], flush=True)
    except Exception as e:
        log(f"(could not fetch logs: {e})")
    log("---- system logs (tail) ----")
    try:
        print("\n".join(client.system_logs().splitlines()[:30]), flush=True)
    except Exception:
        pass


def start_plugins(client: XbinClient, plugins):
    for name, cat in plugins:
        log(f"starting plugin {name} ({cat}) ...")
        client.start_plugin(name, cat)


def wait_plugins_ready(client: XbinClient, plugins, build_timeout: float = 900, poll: float = 3):
    """Wait until every target plugin is RUNNING+HEALTHY. Fail fast on ERROR/CRASHED."""
    deadline = time.time() + build_timeout
    last = {}
    while time.time() < deadline:
        ok = True
        for name, cat in plugins:
            st = _plugin_state(client, name, cat) or {}
            status, health = st.get("status", "?"), st.get("health", "?")
            key = f"{name}/{cat}"
            if last.get(key) != (status, health):
                log(f"  {key}: status={status} health={health}"
                    + (f" error={st.get('error')}" if st.get("error") else ""))
                last[key] = (status, health)
            if status in ("ERROR", "CRASHED"):
                log(f"[x] {key} entered {status}")
                dump_logs(client, name, cat)
                raise RuntimeError(f"plugin {key} failed to start ({status})")
            if not (status == "RUNNING" and health == "HEALTHY"):
                ok = False
        if ok:
            log("all plugins RUNNING + HEALTHY")
            return True
        time.sleep(poll)
    raise TimeoutError(f"plugins not ready within {build_timeout}s")


# --------------------------------------------------------------------------- #
# Results polling + summary
# --------------------------------------------------------------------------- #
def poll_results(client: XbinClient, require_categories, plugins, timeout: float, poll: float = 5):
    """Wait until each required category has >=1 hypothesis. Bail if a plugin crashes."""
    deadline = time.time() + timeout
    seen_counts = {}
    while time.time() < deadline:
        # Bail early if a required plugin crashed mid-analysis.
        for name, cat in plugins:
            st = _plugin_state(client, name, cat) or {}
            if st.get("status") in ("ERROR", "CRASHED"):
                log(f"[x] {name}/{cat} crashed during analysis")
                dump_logs(client, name, cat)
                raise RuntimeError(f"plugin {name}/{cat} crashed during analysis")
        counts = {cat: len(client.results(cat)) for cat in require_categories}
        if counts != seen_counts:
            log("results so far: " + ", ".join(f"{c}={n}" for c, n in counts.items()))
            seen_counts = counts
        if all(n >= 1 for n in counts.values()):
            log("all required categories populated")
            return True
        time.sleep(poll)
    raise TimeoutError(
        f"results not populated within {timeout}s (last counts: {seen_counts})")


def _resolved_text(state, top):
    """The orchestrator's rendering of the top result (from the producing
    plugin's declared headline); a JSON preview if it sent none."""
    text = state.get("display_summary")
    if text:
        return text[:80]
    data = top.get("data")
    return data if isinstance(data, str) else json.dumps(data)[:60]


def summarize(client: XbinClient, categories, expected_backends=()):
    print("\n" + "=" * 72, flush=True)
    print("E2E RESULT SUMMARY", flush=True)
    print("=" * 72, flush=True)
    grand_backends = {}
    for cat in categories:
        results = client.results(cat)
        print(f"\n### {cat}: {len(results)} function(s)", flush=True)
        conflicts = 0
        backends = {}
        for item_key in sorted(results.keys()):
            state = results[item_key]
            hyps = state.get("hypotheses", [])
            if not hyps:
                continue
            top = hyps[0]
            status = state.get("status")
            if status == "CONFLICTED":
                conflicts += 1
            for h in hyps:
                b = h.get("backend", "?")
                backends[b] = backends.get(b, 0) + 1
                grand_backends[b] = grand_backends.get(b, 0) + 1
            # Stamps live on the item, keyed by the hypothesis they target.
            vc = sum(1 for v in state.get("verifications", [])
                     if v.get("target_id") == top.get("id") and v.get("verdict") == "PASS")
            boosted = float(top.get("score", 0)) >= 1.5  # arbiter _SCORE_SINGLE/_CONSENSUS
            flags = []
            if status == "CONFLICTED":
                flags.append("CONFLICTED")
            if vc:
                flags.append(f"+{vc} vouch")
            if boosted:
                flags.append("arbiter")
            flag_s = f"  [{', '.join(flags)}]" if flags else ""
            print(f"  {item_key}  via {top.get('backend'):<20} "
                  f"score={top.get('score')}  {_resolved_text(state, top)}{flag_s}",
                  flush=True)
        print(f"  -- {conflicts} conflicted; hypotheses by backend: "
              + ", ".join(f"{b}:{n}" for b, n in sorted(backends.items())), flush=True)
        audit = client.audit(cat)
        n_audit = len([l for l in audit.splitlines() if l.strip()]) if audit else 0
        print(f"  -- audit trail: {n_audit} entries", flush=True)
    print("\nHypotheses by backend (all categories): "
          + (", ".join(f"{b}:{n}" for b, n in sorted(grand_backends.items())) or "none"), flush=True)
    # Call out every producer in the fleet that contributed nothing. A
    # started-but-silent producer is the failure mode worth surfacing, and naming
    # no tool in particular keeps this driver usable for any plugin set.
    #
    # Rankers and verifiers are excluded by role, not by name: a ranker calls
    # update_rank and a verifier submit_verification, so neither ever posts a
    # hypothesis. Counting them as "silent" would flag a perfectly healthy
    # arbiter on every single run and train the reader to ignore the line.
    if expected_backends:
        roles = {}
        try:
            for p in client.available().get("plugins", []):
                roles[p["name"]] = (p.get("is_ranker"), p.get("is_validator"))
        except Exception:
            pass
        producers, non_producers = [], []
        for b in expected_backends:
            is_ranker, is_validator = roles.get(b, (False, False))
            (non_producers if (is_ranker or is_validator) else producers).append(b)
        silent = sorted(b for b in producers if not grand_backends.get(b))
        print(f"silent producers: {', '.join(silent) if silent else 'none'}"
              + ("  (check their container logs)" if silent else ""), flush=True)
        if non_producers:
            print("not producers (post no hypotheses by role): "
                  + ", ".join(sorted(non_producers)), flush=True)
    print("=" * 72 + "\n", flush=True)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def run_tier(tier: str, attach: bool = False, binary: str | None = None,
             reference: str | None = None, teardown: bool = False,
             build_timeout: float = 900, result_timeout: float | None = None,
             orch_log: str | None = None) -> int:
    cfg = TIERS[tier]
    binary = binary or DEFAULT_BINARY
    result_timeout = result_timeout if result_timeout is not None else cfg["result_timeout"]
    client = XbinClient()
    proc = None
    try:
        if attach:
            log("attaching to a running orchestrator ...")
            if not wait_for_ready(timeout=15):
                log("[x] no orchestrator reachable on :8000/:50051 (start one, or drop --attach)")
                return 2
        else:
            proc = boot_orchestrator(orch_log)
            if not wait_for_ready(timeout=45):
                log("[x] orchestrator did not become ready within 45s")
                return 2
        log(f"orchestrator ready; tier={tier}, binary={binary}")

        if not os.path.exists(binary):
            log(f"[x] test binary not found: {binary}")
            return 2

        # Validate the reference here rather than letting open() raise a bare
        # Errno 2 from inside the multipart upload. references/ is optional and
        # may not exist at all, so a path that was explicitly asked for and is
        # missing deserves a clear message -- silently dropping it would change
        # what the run actually tested.
        if reference and not os.path.exists(reference):
            log(f"[x] reference binary not found: {reference}")
            log("    references/ is optional; omit --reference to use the plugin's own default")
            return 2

        start_plugins(client, cfg["plugins"])
        wait_plugins_ready(client, cfg["plugins"], build_timeout=build_timeout)

        log(f"uploading {os.path.basename(binary)} (requested={cfg['requested']}) ...")
        resp = client.upload(binary, cfg["requested"], reference=reference)
        log(f"upload response: {resp}")

        poll_results(client, cfg["require"], cfg["plugins"], timeout=result_timeout)
        summarize(client, cfg["require"], [n for n, _c in cfg["plugins"]])
        log("E2E PASSED")
        return 0
    except Exception as e:
        log(f"[x] E2E FAILED: {e}")
        return 1
    finally:
        if teardown:
            for name, cat in cfg["plugins"]:
                try:
                    client.stop_plugin(name, cat)
                except Exception:
                    pass
        if proc is not None:
            log("terminating orchestrator ...")
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()


def main() -> int:
    ap = argparse.ArgumentParser(description="xbin full-stack E2E driver")
    known = sorted(TIERS)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--tier", dest="tier", default=None,
                   help=f"tier to run (defined by the plugin manifests; found: {', '.join(known) or 'none'})")
    # Shorthand flags for whatever tiers the manifests actually define, so
    # `--smoke` keeps working without this file naming any tier itself.
    for tier_name in known:
        g.add_argument(f"--{tier_name}", action="store_const", dest="tier", const=tier_name,
                       help=f"shorthand for --tier {tier_name}")
    ap.add_argument("--list-tiers", action="store_true", help="print the derived tiers and exit")
    ap.add_argument("--attach", action="store_true", help="use an already-running orchestrator")
    ap.add_argument("--binary", default=None, help=f"firmware to analyze (default: {DEFAULT_BINARY})")
    ap.add_argument("--reference", default=None, help="optional symbolized reference binary")
    ap.add_argument("--teardown", action="store_true", help="stop plugin containers at the end")
    ap.add_argument("--build-timeout", type=float, default=900)
    ap.add_argument("--result-timeout", type=float, default=None)
    ap.add_argument("--orch-log", default=None, help="write orchestrator output to this file")
    args = ap.parse_args()

    if args.list_tiers:
        if not TIERS:
            print("no tiers defined -- no installed plugin declares `tiers` in its xbin-plugin.toml")
            return 0
        for tier_name in sorted(TIERS):
            cfg = TIERS[tier_name]
            print(f"{tier_name}:")
            print(f"  plugins        {', '.join(f'{n} ({c})' for n, c in cfg['plugins'])}")
            print(f"  requires       {', '.join(cfg['require'])}")
            print(f"  result timeout {cfg['result_timeout']}s")
        return 0

    tier = args.tier or ("smoke" if "smoke" in TIERS else (sorted(TIERS)[0] if TIERS else None))
    if tier not in TIERS:
        log(f"[x] unknown tier {tier!r}; defined by the manifests: {', '.join(sorted(TIERS)) or 'none'}")
        return 2
    return run_tier(tier, attach=args.attach, binary=args.binary, reference=args.reference,
                    teardown=args.teardown, build_timeout=args.build_timeout,
                    result_timeout=args.result_timeout, orch_log=args.orch_log)


if __name__ == "__main__":
    sys.exit(main())

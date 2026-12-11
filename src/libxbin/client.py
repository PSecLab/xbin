import os
import time
import requests
from typing import List, Dict, Any, Optional, Union, Tuple

from .exceptions import (
    XbinError,
    XbinConnectionError,
    AnalysisTimeoutError,
    PluginError,
    APIError,
)
from .models import (
    PluginInfo,
    Hypothesis,
    VerificationStamp,
    BlackboardItem,
    ConsensusCFG,
    CFGNode,
    CFGEdge,
    FunctionBoundary,
    HypothesisDisplay,
    ItemDisplay,
    LLMStatus,
    Binary,
    Answer,
    Check,
    Verification,
    VerificationProgress,
    Finding,
    Function,
    FunctionView,
    Item,
    Plan,
    PlanStep,
)


def _check(c: Dict[str, Any]) -> Check:
    return Check(verifier=c.get("verifier") or "", verdict=c.get("verdict") or "ABSTAIN",
                 check_id=c.get("check_id"), property=c.get("property"), scope=c.get("scope") or {},
                 method=c.get("method"), effect=c.get("effect"), summary=c.get("summary") or "",
                 reason_code=c.get("reason_code"), assumptions=list(c.get("assumptions") or []),
                 payload=c.get("payload"), witness=bool(c.get("witness")), conditional=bool(c.get("conditional")),
                 legacy=bool(c.get("legacy")), stale=bool(c.get("stale")), origin=c.get("origin"),
                 coverage=c.get("coverage") or {})


def _verification(v: Optional[Dict[str, Any]]) -> Verification:
    v = v or {}
    return Verification(state=v.get("state") or "absent", supported=list(v.get("supported") or []),
                        contradicted=list(v.get("contradicted") or []), conflicts=list(v.get("conflicts") or []),
                        payload_failures=list(v.get("payload_failures") or []), counts=dict(v.get("counts") or {}),
                        checks=[_check(c) for c in v.get("checks") or []])


def _progress(v: Optional[Dict[str, Any]]) -> VerificationProgress:
    v = v or {}
    return VerificationProgress(state=v.get("state") or "unknown", outcomes=dict(v.get("outcomes") or {}))


def _answer(a: Dict[str, Any]) -> Answer:
    return Answer(id=a.get("id", ""), claim=a.get("claim") or {}, score=a.get("score", 0.0),
                  confidence=a.get("confidence", 0.0), producers=a.get("producers") or [],
                  verified_by=a.get("verified_by") or [], rejected_by=a.get("rejected_by") or [],
                  base_score=a.get("base_score"), payload=a.get("payload"),
                  payload_variants=a.get("payload_variants") or 1,
                  verification=_verification(a.get("verification")), rank_basis=a.get("rank_basis") or {})


def _finding(cat: str, f: Dict[str, Any]) -> Finding:
    return Finding(category=cat, status=f.get("status") or "", best=_answer(f["best"]),
                   alternatives=[_answer(a) for a in f.get("alternatives") or []], checks=f.get("checks") or {})


def parse_function_view(data: Dict[str, Any]) -> FunctionView:
    """A /api/v1/functions response (or a saved export of one) as dataclasses."""
    functions = []
    for fn in data.get("functions") or []:
        findings = {cat: _finding(cat, f) for cat, f in (fn.get("findings") or {}).items()}
        functions.append(Function(address=fn["address"], findings=findings))
    def item(cat, it):
        f = it.get("finding") or it            # the REST shape, or a libxbin export (asdict)
        return Item(category=cat, key=it["key"], finding=_finding(cat, f))
    items = {cat: [item(cat, it) for it in found] for cat, found in (data.get("items") or {}).items()}
    b = data.get("binary")
    return FunctionView(binary=Binary.from_dict(b) if b else None,
                        functions=functions, view_version=data.get("view_version", 1),
                        format_version=data.get("format_version", 1), items=items,
                        verification=_progress(data.get("verification")))


def parse_plan(data: Dict[str, Any]) -> Plan:
    """A /api/v1/plan response as dataclasses."""
    steps = {key: PlanStep(key=key, name=st.get("name", ""), category=st.get("category", ""),
                           role=st.get("role", ""), state=st.get("state", ""), reason=st.get("reason"),
                           detail=st.get("detail"), mode=st.get("mode"), consumes=st.get("consumes") or [],
                           refines=st.get("refines"), verify=st.get("verify") or {})
             for key, st in (data.get("steps") or {}).items()}
    return Plan(binary_id=data.get("binary_id", ""), phase=data.get("phase", ""), round=data.get("round", 0),
                categories=data.get("categories") or {}, steps=steps, unserved=data.get("unserved") or {},
                requested=data.get("requested") or [], facts=data.get("facts") or {},
                producers_complete=bool((data.get("summary") or {}).get("producers_complete")),
                verification=_progress((data.get("summary") or {}).get("verification")))


def _stamp(v: Dict[str, Any], default_target: str = "") -> VerificationStamp:
    return VerificationStamp(
        target_id=v.get("target_id", default_target),
        verdict=v.get("verdict", "ABSTAIN"),
        verifier_name=v.get("verifier_name", "unknown"),
        verifier_version=v.get("verifier_version", "1.0"),
        timestamp=v.get("timestamp", 0.0),
        confidence=v.get("confidence"),
        evidence=v.get("evidence"),
    )


class AnalysisJob:
    """Represents a submitted binary analysis job on the xbin blackboard."""

    def __init__(self, client: "XbinClient", filename: str, requested_goals: List[str],
                 binary_id: str = "", categories: Optional[List[str]] = None):
        self.client = client
        self.filename = filename
        self.requested_goals = requested_goals
        self.binary_id = binary_id
        # What the orchestrator planned: the requested categories, or every
        # one that applies when none were, plus what their tools build on.
        self.categories = categories or requested_goals
        self.start_time = time.time()

    def plan(self) -> Plan:
        return self.client.plan(self.binary_id or None)

    def wait(self, timeout: float = 3600.0, poll_interval: float = 2.0) -> FunctionView:
        """Block until the binary's plan is complete (every planned tool has
        run and refinement has finished), then return its function view."""
        self.client.wait_for_plan(self.binary_id or None, timeout, poll_interval)
        return self.client.functions(self.binary_id or None)

    def wait_for_results(
        self, timeout: float = 60.0, poll_interval: float = 1.0
    ) -> Dict[str, Dict[str, BlackboardItem]]:
        """Block until results appear on the requested blackboard categories or timeout is reached."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            results = self.get_results()
            if any(len(cat_results) > 0 for cat_results in results.values()):
                return results
            time.sleep(poll_interval)
        
        # Check one final time before raising timeout
        results = self.get_results()
        if any(len(cat_results) > 0 for cat_results in results.values()):
            return results
        raise AnalysisTimeoutError(
            f"No results populated for {self.filename} within {timeout} seconds."
        )

    def get_results(self, category: Optional[str] = None) -> Dict[str, Dict[str, BlackboardItem]]:
        """Fetch current blackboard results for requested goals or a specific category."""
        target_cats = [category] if category else self.categories
        all_results = {}
        for cat in target_cats:
            all_results[cat] = self.client.get_blackboard(cat)
        return all_results

    def get_cfg(self, item_key: str) -> ConsensusCFG:
        """Fetch consensus Control Flow Graph for a specific function/item key."""
        return self.client.get_cfg(item_key)

    def get_boundaries(self) -> List[FunctionBoundary]:
        """Fetch recovered function boundary start addresses and sizes."""
        return self.client.get_function_boundaries()

    def get_summary(self, category: str, item_key: str) -> str:
        """Fetch human-readable summary (LLM-summarized or the declared headline) for an item."""
        return self.client.get_summary(category, item_key)


class XbinClient:
    """Client library for interacting with the xbin Multi-Analysis Blackboard Orchestrator."""

    def __init__(
        self,
        url: str = os.getenv("XBIN_URL", "http://localhost:8000"),
        grpc_target: str = "localhost:50051",
        timeout: float = 10.0,
    ):
        self.url = url.rstrip("/")
        self.grpc_target = grpc_target
        self.timeout = timeout

    def _request(self, method: str, endpoint: str, **kwargs) -> Any:
        url = f"{self.url}{endpoint}"
        if "timeout" not in kwargs:
            kwargs["timeout"] = self.timeout
        try:
            resp = requests.request(method, url, **kwargs)
        except requests.RequestException as e:
            raise XbinConnectionError(f"Failed to connect to xbin orchestrator at {url}: {e}") from e

        if resp.status_code >= 400:
            raise APIError(resp.status_code, resp.text)

        try:
            return resp.json()
        except ValueError:
            return resp.text

    def health(self) -> Dict[str, Any]:
        """Query orchestrator health status."""
        return self._request("GET", "/api/v1/health")

    def is_ready(self) -> bool:
        """Return True if orchestrator is online and healthy."""
        try:
            h = self.health()
            return h.get("orchestrator") == "HEALTHY" or h.get("status") == "ok"
        except XbinError:
            return False

    def start_local_orchestrator(self, timeout: float = 10.0) -> bool:
        """Launch local xbin-orchestrator background process if not already running."""
        if self.is_ready():
            return True
        import subprocess, sys
        cmd = [sys.executable, "-m", "xbin_orchestrator.main", "--no-browser"]
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.is_ready():
                return True
            time.sleep(0.5)
        return self.is_ready()

    def list_plugins(self) -> List[PluginInfo]:
        """List all discovered plugins, their categories, statuses, and badges."""
        data = self._request("GET", "/api/v1/plugins/available")
        plugins = []
        for p in data.get("plugins", []):
            plugins.append(
                PluginInfo(
                    name=p["name"],
                    category=p["category"],
                    status=p.get("status", "STOPPED"),
                    health=p.get("health", "UNKNOWN"),
                    last_beat=p.get("last_beat", 0.0),
                    is_validator=p.get("is_validator", False),
                    is_ranker=p.get("is_ranker", False),
                    display_name=p.get("display_name", p["name"]),
                    description=p.get("description", ""),
                    error=p.get("error"),
                    weight=p.get("weight", 0.5),
                    tiers=list(p.get("tiers", [])),
                    consumes=list(p.get("consumes") or []),
                    accepts=dict(p.get("accepts") or {}),
                )
            )
        return plugins

    def start_plugin(self, name: str, category: str) -> Dict[str, Any]:
        """Start a specific worker plugin."""
        return self._request("POST", f"/api/v1/plugins/{name}/start?category={category}")

    def stop_plugin(self, name: str, category: str) -> Dict[str, Any]:
        """Stop a running worker plugin."""
        return self._request("POST", f"/api/v1/plugins/{name}/stop?category={category}")

    def bulk_start(self, category: Optional[str] = None) -> List[str]:
        """Start all available plugins or all plugins in a given category."""
        plugins = self.list_plugins()
        started = []
        for p in plugins:
            if category and p.category != category:
                continue
            if p.status not in ["RUNNING", "BUILDING", "STARTING"]:
                self.start_plugin(p.name, p.category)
                started.append(p.name)
        return started

    def bulk_stop(self, category: Optional[str] = None) -> List[str]:
        """Stop all running plugins or running plugins in a given category."""
        plugins = self.list_plugins()
        stopped = []
        for p in plugins:
            if category and p.category != category:
                continue
            if p.status == "RUNNING":
                self.stop_plugin(p.name, p.category)
                stopped.append(p.name)
        return stopped

    def analyze(
        self,
        binary_path: str,
        goals: Optional[List[str]] = None,
        reference_path: Optional[str] = None,
        reference_name: Optional[str] = None,
        auto_start_plugins: bool = False,
    ) -> AnalysisJob:
        """Alias for upload_binary."""
        return self.upload_binary(binary_path, goals, reference_path, reference_name, auto_start_plugins)

    def upload_binary(
        self,
        binary_path: str,
        goals: Optional[List[str]] = None,
        reference_path: Optional[str] = None,
        reference_name: Optional[str] = None,
        auto_start_plugins: bool = False,
    ) -> AnalysisJob:
        """Announce a binary for analysis. ``goals`` are the categories wanted;
        leave it empty for every analysis an installed plugin can do on this
        binary. The orchestrator plans the run and starts the plugins it needs
        (``auto_start_plugins`` additionally starts every plugin of each goal
        first, as older orchestrators required). ``job.wait()`` blocks until
        the plan is complete."""
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Target binary not found at: {binary_path}")

        requested_goals = list(goals or [])
        filename = os.path.basename(binary_path)

        if auto_start_plugins:
            for cat in requested_goals:
                self.bulk_start(category=cat)

        with open(binary_path, "rb") as f:
            files = {"file": (filename, f)}
            data = {"requested_analyses": ",".join(requested_goals)}

            if reference_path and os.path.exists(reference_path):
                ref_filename = os.path.basename(reference_path)
                with open(reference_path, "rb") as rf:
                    files["reference"] = (ref_filename, rf)
                    res = self._request("POST", "/api/v1/upload", data=data, files=files)
            else:
                if reference_name:
                    data["reference_name"] = reference_name
                res = self._request("POST", "/api/v1/upload", data=data, files=files)

        res = res if isinstance(res, dict) else {}
        return AnalysisJob(self, filename, requested_goals, binary_id=res.get("binary_id", ""),
                           categories=sorted(res.get("categories") or []) or None)

    def get_blackboard(self, category: str) -> Dict[str, BlackboardItem]:
        """Fetch all results stored on the blackboard for a category."""
        data = self._request("GET", f"/api/v1/blackboard/{category}/results")
        raw_results = data.get("results", {})
        parsed = {}

        for item_key, item_data in raw_results.items():
            # Stamps are stored on the item, keyed by the hypothesis they target.
            item_stamps = item_data.get("verifications", []) or []
            hypotheses = []
            for h in item_data.get("hypotheses", []):
                hyp_id = h.get("id", "")
                raw = [v for v in item_stamps if v.get("target_id") == hyp_id] + list(h.get("verifications", []))
                verifications = [_stamp(v, hyp_id) for v in raw]
                validators = h.get("validators") or [v.verifier_name for v in verifications if v.verdict == "PASS"]
                hypotheses.append(
                    Hypothesis(
                        id=h.get("id", f"{h.get('backend')}-{item_key}"),
                        backend=h.get("backend", "unknown"),
                        score=h.get("score", 0.0),
                        raw_conf=h.get("raw_conf", 1.0),
                        data=h.get("data", {}),
                        verifications=verifications,
                        validators=validators,
                        producers=h.get("producers") or [h.get("backend", "unknown")],
                        schema_errors=h.get("schema_errors") or [],
                        schema_warnings=h.get("schema_warnings") or [],
                    )
                )

            top_hyp = hypotheses[0] if hypotheses else None
            parsed[item_key] = BlackboardItem(
                item_key=item_key,
                category=category,
                hypotheses=hypotheses,
                top_hypothesis=top_hyp,
                display_summary=item_data.get("display_summary"),
            )

        return parsed

    def binaries(self) -> Tuple[Optional[str], List[Binary]]:
        """``(current binary id, every binary uploaded this session)``."""
        data = self._request("GET", "/api/v1/binaries")
        return data.get("current"), [Binary.from_dict(b) for b in data.get("binaries") or []]

    def plan(self, binary_id: Optional[str] = None) -> Plan:
        """A binary's analysis plan (default: the current binary's)."""
        params = {"binary_id": binary_id} if binary_id else None
        return parse_plan(self._request("GET", "/api/v1/plan", params=params))

    def wait_for_plan(self, binary_id: Optional[str] = None, timeout: float = 3600.0,
                      poll_interval: float = 2.0) -> Plan:
        """Block until a binary's plan is complete; raises AnalysisTimeoutError."""
        deadline = time.time() + timeout
        while True:
            plan = self.plan(binary_id)
            if plan.complete:
                return plan
            if time.time() >= deadline:
                running = ", ".join(s.key for s in plan.steps.values() if s.state in ("waiting", "dispatched", "running"))
                raise AnalysisTimeoutError(f"plan for {plan.binary_id[:12]} not complete after {timeout}s "
                                           f"({plan.phase}; still: {running or 'none'})")
            time.sleep(poll_interval)

    def wait_for_verification(self, binary_id: Optional[str] = None, timeout: float = 3600.0,
                              poll_interval: float = 2.0) -> Plan:
        """Block until a binary's verification has finished (drained or
        partial -- bounded verification always finishes), independently of
        whether refinement is still going; raises AnalysisTimeoutError."""
        deadline = time.time() + timeout
        while True:
            plan = self.plan(binary_id)
            if plan.verification.finished and plan.producers_complete:
                return plan
            if time.time() >= deadline:
                raise AnalysisTimeoutError(f"verification of {plan.binary_id[:12]} not finished after {timeout}s "
                                           f"({plan.verification.state})")
            time.sleep(poll_interval)

    def functions(self, binary_id: Optional[str] = None) -> FunctionView:
        """Everything known about each function of a binary (default: the
        current one), from the known categories, in their standard format
        only. Build downstream analyses on this: it names no tool and carries
        no tool-specific fields, so it keeps working as tools change."""
        params = {"binary_id": binary_id} if binary_id else None
        return parse_function_view(self._request("GET", "/api/v1/functions", params=params))

    def get_standards(self) -> Dict[str, Any]:
        """The standard result formats of the known categories (item key,
        fields, and what makes two results the same claim), as the
        orchestrator enforces them. See docs/result_formats.md."""
        return self._request("GET", "/api/v1/standards")

    def get_cfg(self, item_key: str) -> ConsensusCFG:
        """Fetch the consensus control-flow graph of the function at
        ``item_key`` (its entry address; any spelling, e.g. ``0x00401000``)."""
        try:
            data = self._request("GET", f"/api/v1/blackboard/cfg_generation/{item_key}/consensus")
        except APIError as e:
            if e.status_code == 404:
                return ConsensusCFG(item_key=item_key, nodes={}, edges={})
            raise
        nodes = {}
        for n_id, n_data in data.get("nodes", {}).items():
            nodes[n_id] = CFGNode(
                id=n_id,
                label=n_data.get("label", n_id),
                avg_confidence=n_data.get("avgConf", 1.0),
                vouches=n_data.get("vouches", []),
            )
        edges = {}
        for e_id, e_data in data.get("edges", {}).items():
            edges[e_id] = CFGEdge(
                id=e_id,
                source=e_data.get("source", ""),
                target=e_data.get("target", ""),
                avg_confidence=e_data.get("avgConf", 1.0),
                vouches=e_data.get("vouches", []),
            )
        return ConsensusCFG(item_key=item_key, nodes=nodes, edges=edges)

    def get_function_boundaries(self) -> List[FunctionBoundary]:
        """Fetch recovered function boundary start addresses and sizes."""
        blackboard = self.get_blackboard("function_boundary")
        boundaries = []
        for addr, item in blackboard.items():
            if not item.top_hypothesis:
                continue
            data = item.top_hypothesis.data or {}
            boundaries.append(
                FunctionBoundary(
                    addr=addr,
                    end=data.get("end", hex(int(addr, 16) + data.get("size", 0)) if addr.startswith("0x") else "0"),
                    size=data.get("size", 0),
                    name_hint=data.get("name_hint"),
                    confidence=item.top_hypothesis.raw_conf,
                    backend=item.top_hypothesis.backend,
                )
            )
        boundaries.sort(key=lambda b: int(b.addr, 16) if b.addr.startswith("0x") else b.addr)
        return boundaries

    def get_summary(self, category: str, item_key: str) -> str:
        """Fetch human-readable summary for a blackboard item."""
        data = self._request("GET", f"/api/v1/blackboard/{category}/{item_key}/summary")
        return data.get("summary", "")

    def get_display(self, category: str, item_key: str) -> ItemDisplay:
        """Fetch an item rendered for people: its headline, and per hypothesis
        the labelled fields its producer declared plus the stamps on it."""
        data = self._request("GET", f"/api/v1/blackboard/{category}/{item_key}/display")
        return ItemDisplay(
            item_key=data.get("item_key", item_key),
            category=data.get("category", category),
            status=data.get("status"),
            headline=data.get("headline", ""),
            hypotheses=[
                HypothesisDisplay(
                    id=h.get("id", ""),
                    backend=h.get("backend", "unknown"),
                    score=h.get("score", 0.0),
                    raw_conf=h.get("raw_conf", 1.0),
                    details=[(label, text) for label, text in h.get("details", [])],
                    producers=h.get("producers", []),
                    verifications=[_stamp(v, h.get("id", "")) for v in h.get("verifications", [])],
                )
                for h in data.get("hypotheses", [])
            ],
        )

    def llm_status(self) -> LLMStatus:
        """State of the fleet's shared LLM: where it points, whether it answers,
        queue depth and per-plugin usage."""
        d = self._request("GET", "/api/v1/llm/status")
        return LLMStatus(
            upstream=d.get("upstream", ""), model=d.get("model", ""),
            managed=bool(d.get("managed")), reachable=bool(d.get("reachable")),
            max_concurrency=d.get("max_concurrency", 0), in_flight=d.get("in_flight", 0),
            waiting=d.get("waiting", 0), autostart=bool(d.get("autostart", True)),
            usage=d.get("usage", {}),
        )

    def llm(self, prompt: str, system: Optional[str] = None, max_tokens: int = 512,
            temperature: float = 0.0, model: Optional[str] = None, timeout: float = 600) -> str:
        """Ask the fleet's shared LLM through the orchestrator's gateway."""
        messages = ([{"role": "system", "content": system}] if system else []) + \
                   [{"role": "user", "content": prompt}]
        body = {"messages": messages, "max_tokens": max_tokens, "temperature": temperature,
                "stream": False}
        if model:
            body["model"] = model
        try:
            resp = requests.post(f"{self.url}/api/v1/llm/v1/chat/completions", json=body,
                                 headers={"Authorization": "Bearer xbin-libxbin"}, timeout=timeout)
        except requests.RequestException as e:
            raise XbinConnectionError(f"LLM gateway unreachable at {self.url}: {e}") from e
        if resp.status_code >= 400:
            try:
                detail = resp.json()["error"]["message"]
            except Exception:
                detail = resp.text[:300]
            raise APIError(resp.status_code, f"LLM request failed: {detail}")
        return resp.json()["choices"][0]["message"]["content"]

    def get_audit_trail(self, category: str) -> str:
        """Fetch audit trail log for a category blackboard."""
        data = self._request("GET", f"/api/v1/blackboard/{category}/audit")
        return data.get("logs", "")

    def get_system_logs(self) -> str:
        """Fetch system logs from orchestrator."""
        data = self._request("GET", "/api/v1/system/logs")
        return data.get("logs", "")

    def get_worker_logs(self, tail: int = 80) -> str:
        """Fetch worker container logs."""
        data = self._request("GET", f"/api/v1/workers/logs?tail={tail}")
        return data.get("logs", "")

    def clear_session(self) -> Dict[str, Any]:
        """Clear all blackboard data and reset session."""
        return self._request("POST", "/api/v1/session/clear")

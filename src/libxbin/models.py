from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set, Tuple

@dataclass
class PluginInfo:
    name: str
    category: str
    status: str
    health: str
    last_beat: float
    is_validator: bool
    is_ranker: bool
    display_name: str
    description: str
    error: Optional[str] = None
    # Declared in the plugin's xbin-plugin.toml. `weight` is the multiplier
    # applied to this backend's raw confidence when scoring a hypothesis
    # (0.5 when the plugin declares nothing); `tiers` are the end-to-end test
    # tiers the plugin belongs to.
    weight: float = 0.5
    tiers: List[str] = field(default_factory=list)
    # Also declared there: the categories whose results it builds on, and the
    # binaries it can analyse ({"formats": [...], "arches": [...]}; empty = any).
    consumes: List[str] = field(default_factory=list)
    accepts: Dict[str, List[str]] = field(default_factory=dict)

@dataclass
class VerificationStamp:
    target_id: str
    verdict: str
    verifier_name: str
    verifier_version: str
    timestamp: float
    confidence: Optional[float] = None
    evidence: Optional[str] = None

@dataclass
class Hypothesis:
    id: str
    backend: str
    score: float
    raw_conf: float
    data: Dict[str, Any]
    # Stamps targeting this hypothesis. The orchestrator stores stamps on the
    # item, keyed by target_id; the client attaches each to its target.
    verifications: List[VerificationStamp] = field(default_factory=list)
    # Names of the verifiers that stamped this hypothesis PASS.
    validators: List[str] = field(default_factory=list)
    # Every backend that posted this claim; ``backend`` is the first of them.
    producers: List[str] = field(default_factory=list)
    # Where ``data`` breaks its category's standard format: ``schema_errors``
    # only appear when the orchestrator runs with XBIN_SCHEMA_MODE=warn.
    schema_errors: List[str] = field(default_factory=list)
    schema_warnings: List[str] = field(default_factory=list)

@dataclass
class BlackboardItem:
    item_key: str
    category: str
    hypotheses: List[Hypothesis]
    top_hypothesis: Optional[Hypothesis] = None
    display_summary: Optional[str] = None

@dataclass
class HypothesisDisplay:
    """One hypothesis as the details view shows it: ``details`` is a list of
    ``(label, text)`` pairs chosen by the producing plugin's
    ``[display.<category>]`` declaration (every non-empty field when it
    declares none)."""
    id: str
    backend: str
    score: float
    raw_conf: float
    details: List[Tuple[str, str]] = field(default_factory=list)
    producers: List[str] = field(default_factory=list)
    verifications: List[VerificationStamp] = field(default_factory=list)

@dataclass
class ItemDisplay:
    """Human-readable rendering of one blackboard item (``/display``)."""
    item_key: str
    category: str
    status: Optional[str]
    headline: str
    hypotheses: List[HypothesisDisplay] = field(default_factory=list)

@dataclass
class LLMStatus:
    """The fleet's shared LLM gateway (``/api/v1/llm/status``)."""
    upstream: str
    model: str
    managed: bool
    reachable: bool
    max_concurrency: int
    in_flight: int = 0
    waiting: int = 0
    autostart: bool = True
    # caller -> {"requests", "errors", "prompt_tokens", "completion_tokens"}
    usage: Dict[str, Dict[str, int]] = field(default_factory=dict)

@dataclass
class CFGNode:
    id: str
    label: str
    avg_confidence: float
    vouches: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def backends(self) -> Set[str]:
        """Return the set of worker backend names that vouched for this node."""
        return {v["backend"] for v in self.vouches if "backend" in v}

@dataclass
class CFGEdge:
    id: str
    source: str
    target: str
    avg_confidence: float
    vouches: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def backends(self) -> Set[str]:
        """Return the set of worker backend names that vouched for this edge."""
        return {v["backend"] for v in self.vouches if "backend" in v}

@dataclass
class ConsensusCFG:
    item_key: str
    nodes: Dict[str, CFGNode] = field(default_factory=dict)
    edges: Dict[str, CFGEdge] = field(default_factory=dict)

    def successors(self, node_id: str) -> List[CFGNode]:
        """Return all successor basic block nodes reachable from node_id."""
        succ_ids = [e.target for e in self.out_edges(node_id)]
        return [self.nodes[n_id] for n_id in succ_ids if n_id in self.nodes]

    def predecessors(self, node_id: str) -> List[CFGNode]:
        """Return all predecessor basic block nodes that lead to node_id."""
        pred_ids = [e.source for e in self.in_edges(node_id)]
        return [self.nodes[n_id] for n_id in pred_ids if n_id in self.nodes]

    def out_edges(self, node_id: str) -> List[CFGEdge]:
        """Return outgoing edges originating from node_id."""
        return [e for e in self.edges.values() if e.source == node_id]

    def in_edges(self, node_id: str) -> List[CFGEdge]:
        """Return incoming edges targeting node_id."""
        return [e for e in self.edges.values() if e.target == node_id]

    @property
    def root_nodes(self) -> List[CFGNode]:
        """Return entry basic block nodes (nodes with 0 incoming edges)."""
        target_ids = {e.target for e in self.edges.values()}
        return [n for n_id, n in self.nodes.items() if n_id not in target_ids]

    @property
    def leaf_nodes(self) -> List[CFGNode]:
        """Return exit basic block nodes (nodes with 0 outgoing edges)."""
        source_ids = {e.source for e in self.edges.values()}
        return [n for n_id, n in self.nodes.items() if n_id not in source_ids]

    def to_dict(self) -> Dict[str, Any]:
        """Return a serializable dictionary representation of the consensus graph."""
        return {
            "item_key": self.item_key,
            "nodes": [
                {
                    "id": n.id,
                    "label": n.label,
                    "avg_confidence": n.avg_confidence,
                    "backends": list(n.backends),
                }
                for n in self.nodes.values()
            ],
            "edges": [
                {
                    "id": e.id,
                    "source": e.source,
                    "target": e.target,
                    "avg_confidence": e.avg_confidence,
                    "backends": list(e.backends),
                }
                for e in self.edges.values()
            ],
        }

@dataclass
class FunctionBoundary:
    addr: str
    end: str
    size: int
    name_hint: Optional[str] = None
    confidence: float = 1.0
    backend: str = ""


# --------------------------------------------------------------------------- #
# The per-function view (/api/v1/functions): the known categories' results in
# their standard format only. See docs/result_formats.md#reading-results.
# --------------------------------------------------------------------------- #
@dataclass
class Binary:
    """An uploaded binary. ``id`` is the sha256 of its bytes; ``format``
    (elf/pe/macho/raw) and ``arch`` come from its header; ``requested`` is what
    was asked for (empty: everything that applies)."""
    id: str
    filename: str = ""
    size: int = 0
    uploaded_at: str = ""
    format: str = ""
    arch: str = ""
    bits: Optional[int] = None
    endian: Optional[str] = None
    requested: List[str] = field(default_factory=list)

    FIELDS = ("id", "filename", "size", "uploaded_at", "format", "arch", "bits", "endian", "requested")

    @classmethod
    def from_dict(cls, b: Dict[str, Any]) -> "Binary":
        return cls(**{k: b[k] for k in cls.FIELDS if k in b})


# --------------------------------------------------------------------------- #
# The analysis plan of a binary (/api/v1/plan): which plugins analyse it, in
# what order, and how far they are. See docs/architecture.md#planning.
# --------------------------------------------------------------------------- #
@dataclass
class PlanStep:
    """One plugin's part. ``role``: producer / verifier / ranker. ``state``:
    waiting, dispatched, running, done, failed, skipped (``reason`` says why),
    or reactive (verifiers and rankers, which react to results)."""
    key: str
    name: str
    category: str
    role: str
    state: str
    reason: Optional[str] = None
    detail: Optional[str] = None
    mode: Optional[str] = None
    consumes: List[str] = field(default_factory=list)
    refines: Optional[bool] = None
    # Verifiers: how their latest verification drain went (``round``,
    # ``state``, ``outcome``: complete / partial / unavailable / failed /
    # stopped / event_driven, and ``coverage`` counts).
    verify: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationProgress:
    """Where verification of a plan stands, apart from producer completion.
    ``state``: not_planned, pending, running, drained (every verifier
    finished its budgeted checks) or partial (some stopped, ran out of
    budget or were unavailable). ``outcomes``: verifier -> outcome."""
    state: str = "unknown"
    outcomes: Dict[str, Optional[str]] = field(default_factory=dict)

    @property
    def finished(self) -> bool:
        return self.state in ("drained", "partial", "not_planned")


@dataclass
class Plan:
    """``categories`` maps each planned category to why it is included
    (requested, everything, or the input of a plugin); ``unserved`` the ones no
    installed plugin can produce for this binary. ``phase``: analyzing,
    refining (``round`` n), complete."""
    binary_id: str
    phase: str
    round: int
    categories: Dict[str, str]
    steps: Dict[str, PlanStep]
    unserved: Dict[str, str] = field(default_factory=dict)
    requested: List[str] = field(default_factory=list)
    facts: Dict[str, Any] = field(default_factory=dict)
    producers_complete: bool = False
    verification: VerificationProgress = field(default_factory=VerificationProgress)

    @property
    def complete(self) -> bool:
        return self.phase == "complete"

    def by_state(self, state: str) -> List[PlanStep]:
        return [s for s in self.steps.values() if s.state == state]


@dataclass
class Check:
    """One verifier check of an answer: the proposition it tested
    (``property``), over what (``scope``: claim, subclaim, payload, field or
    artifact), how (``method``), and what that meant for the claim
    (``effect``: support, contradiction, diagnostic, none). ``conditional``
    results depend on an unproven assumption; ``legacy`` stamps carry no
    identity and are shown, never counted; ``stale`` ones relied on a fact
    that has since changed."""
    verifier: str
    verdict: str
    check_id: Optional[str] = None
    property: Optional[str] = None
    scope: Dict[str, Any] = field(default_factory=dict)
    method: Optional[str] = None
    effect: Optional[str] = None
    summary: str = ""
    reason_code: Optional[str] = None
    assumptions: List[str] = field(default_factory=list)
    payload: Optional[str] = None
    witness: bool = False
    conditional: bool = False
    legacy: bool = False
    stale: bool = False
    origin: Optional[str] = None
    coverage: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Verification:
    """What has been checked about one answer. ``state``: absent, pending,
    unavailable, partial, complete, stale or legacy. ``supported`` and
    ``contradicted`` list the claim properties with usable support or
    contradiction; ``conflicts`` those with both. Not a score: ``RESOLVED``
    and ``score`` are rankings, this is evidence."""
    state: str = "absent"
    supported: List[str] = field(default_factory=list)
    contradicted: List[str] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    payload_failures: List[str] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)
    checks: List[Check] = field(default_factory=list)

    @property
    def refuted(self) -> bool:
        return bool(self.contradicted)


@dataclass
class Answer:
    """One claim about a function: ``claim`` holds the category's standard
    fields only (e.g. ``{"known_function": "memcpy", "library": "libc"}``).
    ``payload`` is the exact producer payload served (``payload_variants``
    distinct ones share this claim); ``base_score`` is the producers' own
    score before any ranker. ``verified_by`` / ``rejected_by`` only say who
    stamped PASS / FAIL -- read ``verification`` for what was checked."""
    id: str
    claim: Dict[str, Any]
    score: float
    confidence: float
    producers: List[str] = field(default_factory=list)
    verified_by: List[str] = field(default_factory=list)
    rejected_by: List[str] = field(default_factory=list)
    base_score: Optional[float] = None
    payload: Optional[str] = None
    payload_variants: int = 1
    verification: Verification = field(default_factory=Verification)
    rank_basis: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    """One category's answer about one function: the leading claim, the
    competing ones, and the item's status (RESOLVED / CONFLICTED / PENDING)."""
    category: str
    status: str
    best: Answer
    alternatives: List[Answer] = field(default_factory=list)
    # contradicted_candidates, all_contradicted, conflicts
    checks: Dict[str, Any] = field(default_factory=dict)

    @property
    def disputed(self) -> bool:
        return self.status == "CONFLICTED"

    @property
    def all_contradicted(self) -> bool:
        """Every candidate has a usable contradiction: ``best`` is only the
        least-bad by score, not a verified answer."""
        return bool(self.checks.get("all_contradicted"))


@dataclass
class Function:
    """Everything known about one function, keyed by its entry address."""
    address: str
    findings: Dict[str, Finding] = field(default_factory=dict)

    def claim(self, category: str) -> Optional[Dict[str, Any]]:
        f = self.findings.get(category)
        return f.best.claim if f else None

    @property
    def end(self) -> Optional[str]:
        return (self.claim("function_boundary") or {}).get("end")

    @property
    def size(self) -> Optional[int]:
        return (self.claim("function_boundary") or {}).get("size")

    @property
    def names(self) -> List[Tuple[str, Answer]]:
        """Every candidate name, from signature and symbol matching, best first."""
        out = []
        for cat in ("signature_matching", "symbol_matching"):
            f = self.findings.get(cat)
            if f:
                out += [(cat, a) for a in [f.best] + f.alternatives]
        return sorted(out, key=lambda ca: ca[1].score, reverse=True)

    @property
    def name(self) -> Optional[str]:
        names = self.names
        return names[0][1].claim.get("known_function") if names else None

    @property
    def expression(self) -> Optional[str]:
        return (self.claim("equation_recovery") or {}).get("recovered_expression")

    @property
    def model(self) -> Optional[Dict[str, Any]]:
        """The recovered mathematical model (``{kind, inputs, outputs, ...}``), if any."""
        return (self.claim("equation_recovery") or {}).get("model")

    def program(self, language: str) -> Optional[Dict[str, Any]]:
        """An executable form of the model in ``language`` (e.g. ``"julia"``,
        ``"modelica"``): ``{language, source, entry, fidelity, notes}``."""
        for prog in (self.claim("equation_recovery") or {}).get("programs") or []:
            if isinstance(prog, dict) and prog.get("language") == language:
                return prog
        return None

    @property
    def cfg(self) -> Optional[Dict[str, Any]]:
        return self.claim("cfg_generation")

    @property
    def prototype(self) -> Optional[Dict[str, Any]]:
        """``{return_type, return_class, parameters: [{name, type, class,
        location}], variadic, ...}``, if any tool recovered one."""
        return self.claim("function_prototype")

    @property
    def declaration(self) -> Optional[str]:
        """The prototype as a C declaration, as given or rebuilt from its parts."""
        p = self.prototype
        if not p:
            return None
        if p.get("declaration"):
            return p["declaration"]
        params = [f"{q.get('type', '?')} {q.get('name', '')}".strip() for q in p.get("parameters") or []]
        if p.get("variadic"):
            params.append("...")
        return f"{p.get('return_type', '?')} {self.name or 'fcn_' + self.address[2:]}({', '.join(params) or 'void'})"

    @property
    def callees(self) -> Optional[List[str]]:
        """Entry addresses of the functions this one calls directly."""
        cg = self.claim("call_graph")
        return None if cg is None else cg.get("callees", [])

    @property
    def decompiled(self) -> Optional[str]:
        """The best-scoring decompilation's source. Decompilations are not
        compared; ``findings["decompilation"].alternatives`` has the others."""
        return (self.claim("decompilation") or {}).get("source")

    @property
    def capabilities(self) -> List[str]:
        return [c.get("name") for c in (self.claim("function_capabilities") or {}).get("capabilities") or []]

    @property
    def disputed(self) -> List[str]:
        """Categories whose tools disagree about this function."""
        return [c for c, f in self.findings.items() if f.disputed]


@dataclass
class Item:
    """One category's answer about an item that is not a function: an
    address (a string, an indirect branch), a symbol (an import or export)
    or a property of the binary. ``key`` is its canonical item key."""
    category: str
    key: str
    finding: Finding

    @property
    def claim(self) -> Dict[str, Any]:
        return self.finding.best.claim


@dataclass
class FunctionView:
    """A binary in the known categories: ``functions`` joins the per-function
    ones by address; ``items`` holds the rest, by category."""
    binary: Optional[Binary]
    functions: List[Function]
    view_version: int = 1
    format_version: int = 1
    items: Dict[str, List[Item]] = field(default_factory=dict)
    verification: VerificationProgress = field(default_factory=VerificationProgress)

    def __getitem__(self, address: str) -> Function:
        return self._index()[address]

    def get(self, address: str) -> Optional[Function]:
        return self._index().get(address)

    def _index(self) -> Dict[str, Function]:
        return {f.address: f for f in self.functions}

    def item(self, category: str, key: str) -> Optional[Item]:
        return next((i for i in self.items.get(category) or [] if i.key == key), None)

    @property
    def properties(self) -> Dict[str, Any]:
        """The binary's properties: ``{"pie": True, "relro": "full", ...}``."""
        return {i.key: i.claim.get("value") for i in self.items.get("binary_properties") or []}

    @property
    def imports(self) -> List[str]:
        return [i.key for i in self.items.get("imports") or []]

    @property
    def exports(self) -> Dict[str, str]:
        """Exported name -> address."""
        return {i.key: i.claim.get("address") for i in self.items.get("exports") or []}

    @property
    def strings(self) -> Dict[str, str]:
        """Address -> string."""
        return {i.key: i.claim.get("value") for i in self.items.get("strings") or []}

    @property
    def indirect_branches(self) -> Dict[str, List[str]]:
        """Branch address -> its targets."""
        return {i.key: i.claim.get("targets") or [] for i in self.items.get("indirect_branch") or []}

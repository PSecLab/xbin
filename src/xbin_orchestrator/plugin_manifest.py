"""The optional per-plugin ``xbin-plugin.toml`` manifest.

The orchestrator core carries no knowledge of any specific analysis tool. A
plugin declares the things the core would otherwise have to hardcode about it --
its consensus weight, the caches it wants bind-mounted into its container, its
``/dev/shm`` needs, and which end-to-end test tiers it belongs to -- in a
manifest file sitting next to its ``Dockerfile``.

Every field is optional and a plugin with no manifest at all keeps the generic
defaults, so this is purely additive: discovery still works off the
``Dockerfile`` + ``@xbin.plugin(...)`` decorator exactly as before.

Example::

    name     = "my_matcher"
    category = "signature_matching"
    weight   = 1.0
    shm_size = "1g"
    tiers    = ["smoke", "full"]
    e2e_timeout = 1800
    env_passthrough = ["MYTOOL_MODE"]   # forwarded to the container when set
    consumes = ["function_boundary"]    # builds on that category's consensus

    [accepts]                   # what it can analyse (see binfmt.py); omit = anything
    formats = ["elf"]
    arches  = ["arm", "aarch64"]

    [[mounts]]
    cache  = "job_outputs"
    target = "/opt/mytool/job_outputs"

    [[host_mounts]]             # an existing host tree the operator points at
    env       = "MYTOOL_HOME"   # operator sets MYTOOL_HOME=/opt/mytool on the orchestrator
    read_only = true

    [llm]                       # uses the fleet's shared LLM
    env = { url = "MYTOOL_LLM_URL", model = "MYTOOL_LLM_MODEL" }

    [display.signature_matching]
    headline = ["{name} — {notes|section:Summary}", "{name}"]
    prompt   = ["Describe what the function '{name}' does in one sentence."]
    details  = [{ field = "name", label = "Identity" }, "notes"]

``mounts[].cache`` names a subdirectory of the orchestrator's ``CACHE_DIR``
(created world-writable on demand); ``target`` is the absolute path it appears
at inside the worker container. This is how a plugin family that needs state to
survive a container restart asks for it, without the core knowing what that
state is.

``host_mounts[].env`` names an environment variable of the *orchestrator*;
when the operator sets it to an absolute, existing directory, that directory
is bind-mounted at the same path inside the container (tools whose installs
record absolute paths need that) and the variable is forwarded too. The
manifest never names a host path itself: unset, nothing is mounted.
``env_passthrough`` lists further orchestrator variables to forward when set.

``consumes`` lists categories whose results the plugin reads: when it is
planned for a binary, their producers are planned too, and it runs after they
have finished. ``[accepts]`` limits it to binaries of those container
``formats`` (``elf``, ``pe``, ``macho``, ``raw``) and ``arches`` (``arm``,
``aarch64``, ``x86``, ``x86_64``, ``mips``, ``riscv``, ``powerpc``, ...); the
planner skips it, with the reason, for any other. See ``planner.py``.

``[display.<category>]`` says how results posted to ``<category>`` read on the
dashboard, the REST API and ``libxbin`` -- the core knows no category's
``result_data`` schema, so without it a result shows as a JSON preview. Keyed by
category because one plugin may post to several. See ``display.py`` for the
template syntax and how competing declarations are chosen.
"""
import os
import re

try:                                # stdlib on the supported floor (py>=3.11)
    import tomllib as _toml
except ImportError:                 # pragma: no cover - 3.10 dev boxes
    try:
        import tomli as _toml       # type: ignore[no-redef]
    except ImportError:
        _toml = None                # type: ignore[assignment]

MANIFEST_NAME = "xbin-plugin.toml"

# Consensus weight applied to a backend that declares nothing. Matches the
# long-standing fallback in the gRPC servicer.
DEFAULT_WEIGHT = 0.5

# Docker's default /dev/shm is 64m, which is too small for workers that boot an
# emulator. Kept generous by default so no plugin has to opt in to work, and
# overridable per-plugin (shm_size) or fleet-wide (XBIN_DEFAULT_SHM_SIZE).
DEFAULT_SHM_SIZE = os.getenv("XBIN_DEFAULT_SHM_SIZE", "1g")

_SAFE_CACHE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


def read_manifest(plugin_dir):
    """Return the parsed manifest for ``plugin_dir``, or ``{}`` if there isn't
    a readable one. Never raises: a malformed manifest degrades to defaults
    rather than taking the orchestrator down at discovery time."""
    if not plugin_dir or not os.path.isdir(plugin_dir):
        return {}
    path = os.path.join(plugin_dir, MANIFEST_NAME)
    if not os.path.exists(path) or _toml is None:
        return {}
    try:
        with open(path, "rb") as fh:
            data = _toml.load(fh)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def manifest_weight(manifest):
    """Consensus weight declared by a manifest, clamped to [0.0, 1.0]."""
    try:
        return max(0.0, min(1.0, float(manifest["weight"])))
    except (KeyError, TypeError, ValueError):
        return None


_ENV_VAR = re.compile(r"^[A-Z_][A-Z0-9_]*$")


def manifest_host_mounts(manifest, environ=None):
    """``(mounts, missing)``: ``mounts`` is ``[(var, path, read_only)]`` for each
    ``[[host_mounts]]`` whose variable the operator set to an existing absolute
    directory; ``missing`` lists the declared variables that are not."""
    environ = os.environ if environ is None else environ
    mounts, missing = [], []
    for entry in manifest.get("host_mounts", []) or []:
        if not isinstance(entry, dict) or not _ENV_VAR.match(str(entry.get("env", ""))):
            continue
        var = entry["env"]
        path = environ.get(var, "")
        if path.startswith("/") and os.path.isdir(path):
            mounts.append((var, os.path.normpath(path), bool(entry.get("read_only", True))))
        else:
            missing.append(var)
    return mounts, missing


def manifest_env_passthrough(manifest):
    names = manifest.get("env_passthrough") or []
    return [n for n in names if isinstance(n, str) and _ENV_VAR.match(n)] if isinstance(names, list) else []


def manifest_consumes(manifest):
    """Categories this plugin builds on (``consumes``)."""
    return [str(c).strip() for c in _as_list(manifest.get("consumes")) if str(c).strip()]


def manifest_accepts(manifest):
    """``{"formats": [...], "arches": [...]}`` from ``[accepts]``, lower-cased;
    an empty list accepts anything."""
    section = manifest.get("accepts")
    if not isinstance(section, dict):
        return {"formats": [], "arches": []}
    return {field: [str(v).strip().lower() for v in _as_list(section.get(field)) if str(v).strip()]
            for field in ("formats", "arches")}


# Verification profiles (docs/verification.md): what a verifier may spend.
# best_effort is the default: bounded substantive checks with installed
# adapters. preflight only establishes applicability -- it never runs
# execution or solver work and its results carry no semantic weight.
VERIFY_PROFILES = {
    "preflight":   {"budget_seconds": 5.0,   "check_seconds": 0.1, "max_candidates": 3, "solver": False},
    "best_effort": {"budget_seconds": 60.0,  "check_seconds": 5.0, "max_candidates": 3, "solver": False},
    "extended":    {"budget_seconds": 600.0, "check_seconds": 30.0, "max_candidates": 8, "solver": False},
}


def manifest_verification(manifest, name=None):
    """A verifier's ``[verification]`` declaration with the profile's defaults
    filled in: ``{"profile", "budget_seconds", "check_seconds",
    "max_candidates", "solver", "requires", "enabled"}``. The operator can
    force a profile for every verifier (``XBIN_VERIFY_PROFILE``), turn solver
    use on (``XBIN_VERIFY_SOLVER=1``) and disable verifiers by name
    (``XBIN_VERIFY_DISABLE=a,b``)."""
    section = manifest.get("verification")
    section = section if isinstance(section, dict) else {}
    profile = (os.getenv("XBIN_VERIFY_PROFILE") or str(section.get("profile") or "best_effort")).strip().lower()
    if profile not in VERIFY_PROFILES:
        profile = "best_effort"
    out = dict(VERIFY_PROFILES[profile], profile=profile)
    if not os.getenv("XBIN_VERIFY_PROFILE"):
        for field in ("budget_seconds", "check_seconds"):
            try:
                if section.get(field) is not None:
                    out[field] = max(0.0, float(section[field]))
            except (TypeError, ValueError):
                pass
        try:
            if section.get("max_candidates") is not None:
                out["max_candidates"] = max(1, int(section["max_candidates"]))
        except (TypeError, ValueError):
            pass
        out["solver"] = bool(section.get("solver", out["solver"]))
    if os.getenv("XBIN_VERIFY_SOLVER", "").strip().lower() in ("1", "true", "yes"):
        out["solver"] = True
    out["requires"] = [str(v) for v in _as_list(section.get("requires")) if str(v).strip()]
    disabled = {n.strip() for n in os.getenv("XBIN_VERIFY_DISABLE", "").split(",") if n.strip()}
    out["enabled"] = bool(section.get("enabled", True)) and (name or manifest.get("name")) not in disabled
    return out


def verification_env(decl):
    """The environment a verifier container gets from its declaration."""
    return {"XBIN_VERIFY_PROFILE": decl["profile"],
            "XBIN_VERIFY_BUDGET_S": str(decl["budget_seconds"]),
            "XBIN_VERIFY_CHECK_S": str(decl["check_seconds"]),
            "XBIN_VERIFY_MAX_CANDIDATES": str(decl["max_candidates"]),
            "XBIN_VERIFY_SOLVER": "1" if decl["solver"] else "0"}


def manifest_mounts(manifest, cache_dir):
    """Yield ``(host_path, container_path)`` for each declared cache mount.

    ``cache`` is restricted to a plain directory name so a manifest can never
    point the bind-mount at an arbitrary host path, and ``target`` must be
    absolute for Docker to accept it. Anything else is skipped."""
    for entry in manifest.get("mounts", []) or []:
        if not isinstance(entry, dict):
            continue
        cache = entry.get("cache")
        target = entry.get("target")
        if not cache or not target:
            continue
        if not _SAFE_CACHE_NAME.match(str(cache)) or str(cache) in (".", ".."):
            continue
        if not str(target).startswith("/"):
            continue
        yield os.path.join(cache_dir, str(cache)), str(target)


def manifest_shm_size(manifest):
    value = manifest.get("shm_size")
    return str(value) if value else DEFAULT_SHM_SIZE


def iter_plugin_dirs(plugin_dirs, explicit_plugins=()):
    """Yield every directory the orchestrator would treat as a plugin.

    Mirrors the discovery walk in ``list_available_plugins`` -- a directory
    qualifies when it holds a file named exactly ``Dockerfile``. Shared
    base-image bundles under ``plugins/_bases/`` therefore stay invisible here
    as long as they name their build file something else."""
    seen = set()
    for pdir in plugin_dirs or ():
        if not pdir or not os.path.exists(pdir):
            continue
        for root, _dirs, files in os.walk(pdir):
            if "Dockerfile" in files and root not in seen:
                seen.add(root)
                yield root
    for path, _category in explicit_plugins or ():
        if not path or not os.path.exists(path):
            continue
        root = path if os.path.isdir(path) else os.path.dirname(path)
        if root not in seen and os.path.exists(os.path.join(root, "Dockerfile")):
            seen.add(root)
            yield root


def _backend_name(root, manifest, fallback_names):
    return str(manifest.get("name") or (fallback_names or {}).get(root) or os.path.basename(root))


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _display_rule(entry):
    """A headline/prompt rule: a template string, or a table with ``template``
    and optional ``requires`` (fields that must be non-empty for it to apply)."""
    if isinstance(entry, str):
        return {"template": entry, "requires": []} if entry.strip() else None
    if isinstance(entry, dict) and isinstance(entry.get("template"), str) and entry["template"].strip():
        requires = entry.get("requires") or []
        if isinstance(requires, str):
            requires = [requires]
        return {"template": entry["template"], "requires": [str(f) for f in requires if f]}
    return None


def manifest_display(manifest):
    """Per-category presentation declared under ``[display.<category>]``.

    Returns ``{category: {"headline": [rule], "prompt": [rule],
    "details": [(field, label)]}}``, each key present only when declared. A
    rule is ``{"template": str, "requires": [field, ...]}``. Malformed entries
    are dropped rather than raised, like every other manifest field."""
    section = manifest.get("display")
    if not isinstance(section, dict):
        return {}
    out = {}
    for category, spec in section.items():
        if not isinstance(spec, dict):
            continue
        parsed = {}
        for key in ("headline", "prompt"):
            rules = [r for r in (_display_rule(e) for e in _as_list(spec.get(key))) if r]
            if rules:
                parsed[key] = rules
        details = []
        for entry in _as_list(spec.get("details")):
            if isinstance(entry, str) and entry:
                details.append((entry, entry))
            elif isinstance(entry, dict) and isinstance(entry.get("field"), str) and entry["field"]:
                details.append((entry["field"], str(entry.get("label") or entry["field"])))
        if details:
            parsed["details"] = details
        if parsed:
            out[str(category)] = parsed
    return out


LLM_ENV_KEYS = ("url", "model", "api_key")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def manifest_llm(manifest):
    """The plugin's use of the fleet's shared LLM, or ``None`` if it declares none.

    ``llm = true`` or an ``[llm]`` table opts in. ``required`` (default true)
    means starting the plugin brings the shared LLM up first; ``false`` only
    wires the endpoint in. ``env`` maps the gateway's ``url`` / ``model`` /
    ``api_key`` onto environment variable names the plugin's tool already
    reads. Returns ``{"required": bool, "env": {key: VAR}}``; bad entries are
    dropped."""
    section = manifest.get("llm")
    if section is True:
        return {"required": True, "env": {}}
    if not isinstance(section, dict):
        return None
    env = {}
    raw_env = section.get("env")
    if isinstance(raw_env, dict):
        for key, var in raw_env.items():
            if key in LLM_ENV_KEYS and isinstance(var, str) and _ENV_NAME.match(var):
                env[key] = var
    return {"required": section.get("required", True) is not False, "env": env}


def collect_display_specs(plugin_dirs, explicit_plugins=(), fallback_names=None):
    """``category -> [(backend_name, spec), ...]`` from every manifest, in
    discovery order. ``spec`` is one entry of ``manifest_display``."""
    specs = {}
    for root in iter_plugin_dirs(plugin_dirs, explicit_plugins):
        manifest = read_manifest(root)
        if not manifest:
            continue
        name = _backend_name(root, manifest, fallback_names)
        for category, spec in manifest_display(manifest).items():
            specs.setdefault(category, []).append((name, spec))
    return specs


def collect_backend_weights(plugin_dirs, explicit_plugins=(), fallback_names=None):
    """Build the ``backend_name -> weight`` map from on-disk manifests.

    ``fallback_names`` maps a plugin directory to the backend name discovered by
    the decorator scan, so a manifest that omits ``name`` still lands under the
    right key."""
    weights = {}
    for root in iter_plugin_dirs(plugin_dirs, explicit_plugins):
        manifest = read_manifest(root)
        if not manifest:
            continue
        weight = manifest_weight(manifest)
        if weight is None:
            continue
        weights[_backend_name(root, manifest, fallback_names)] = weight
    return weights

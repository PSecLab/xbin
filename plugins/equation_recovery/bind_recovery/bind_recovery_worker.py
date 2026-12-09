"""BIND (bottom-up binary numerical recovery) as an xbin plugin.

BIND recovers what a firmware function computes as a validated mathematical
model: binary-derived path guards, PySR-fitted numerical pieces, memory/state
effects, checked against fresh executions of the original binary. This plugin
drives an operator-installed BIND headless -- through BIND's own session
dashboard API, exactly as its "Recover all" button does -- and posts every
model BIND admits to `equation_recovery` in xbin's standard format:

    model       the model as data: kind, typed inputs/outputs, guards, pieces
    program     BIND's standalone Julia program for it (bit-level semantics)
    validation  BIND's own validation status for it
    recovered_expression  a readable rendering

BIND needs an execution recipe for a binary (a target-bound ``*.bind.json``
profile); the plugin finds it by the binary's sha256. See README.md.
"""
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request

import xbin

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # its sibling module, however it is loaded
import modelica_export  # noqa: E402

CATEGORY = "equation_recovery"
BIND_ROOT = os.environ.get("BIND_ROOT", "")
BIND_DEPS = os.environ.get("BIND_DEPS", "")
MODE = os.environ.get("BIND_MODE", "live")              # live | saved
TIMEOUT = float(os.environ.get("BIND_TIMEOUT", "5400"))
STATE = os.environ.get("BIND_STATE_DIR", "/var/lib/bind")
JULIA_DEPOT = os.environ.get("BIND_JULIA_DEPOT", "")
WORKERS = os.environ.get("BIND_WORKERS", "")

KINDS = {"piecewise_scalar": "piecewise", "guarded_function": "guarded_function",
         "learned_binary_control_graph": "state_transition", "piecewise_memory_function": "piecewise_memory"}


# --------------------------------------------------------------------------- #
# BIND's results -> xbin's standard model (pure; tested without BIND)
# --------------------------------------------------------------------------- #
def portable(value):
    """Drop host paths: a claim must mean the same on every machine."""
    if isinstance(value, dict):
        return {k: portable(v) for k, v in value.items() if not _is_path(v)}
    if isinstance(value, list):
        return [portable(v) for v in value if not _is_path(v)]
    return value


def _is_path(v):
    return isinstance(v, str) and v.startswith("/") and "/" in v[1:]


def signal(binding, fallback_name):
    """One BIND input/output binding as a typed standard signal."""
    if "register" in binding:                       # guarded-function form
        kind = binding.get("kind", "float")
        return {"name": binding.get("name") or binding["register"],
                "type": "float32" if kind == "float" else "uint32",
                "location": f"register:{binding['register']}"}
    precision = binding.get("precision", 32)
    loc = f"{binding.get('storage', 'register')}:{binding.get('storage_name', '?')}"
    if binding.get("offset"):
        loc += f"+{binding['offset']}"
    return {"name": binding.get("name") or fallback_name,
            "type": "float64" if precision == 64 else "float32", "location": loc}


_FUNC = re.compile(r"function (\w+)\(([^)]*)\)\n(.*?)\nend", re.S)
_ASSIGN = re.compile(r"^(\w+) = (.+)$")
_INFIX = {"+", "-", "*", "/", "^"}


def _split_args(text):
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
            continue
        depth += ch in "(["
        depth -= ch in ")]"
        cur += ch
    return out + ([cur.strip()] if cur.strip() else [])


def _constant(term):
    m = re.fullmatch(r"reinterpret\(Float(32|64), 0x([0-9a-f]+)\)", term)
    if not m:
        lit = re.fullmatch(r"Float(?:32|64)\(([-+0-9.eE]+)\)", term)
        return lit.group(1) if lit else None
    import struct
    bits = int(m.group(2), 16)
    value = struct.unpack("<f", struct.pack("<I", bits))[0] if m.group(1) == "32" \
        else struct.unpack("<d", struct.pack("<Q", bits))[0]
    return repr(float(f"{value:.9g}"))


def render_component(julia, component_id, names=None):
    """A PySR component (straight-line Julia SSA, as BIND saves it) as one infix
    expression; calls to other components in the same source are inlined.
    ``names`` renames the arguments ``a0, a1, ...``. None when unparseable."""
    funcs = {m.group(1): m for m in _FUNC.finditer(julia or "")}

    def render(fid, args, depth=0):
        m = funcs.get(fid)
        if m is None or depth > 16:
            return None
        params = [a.split("::")[0].strip() for a in m.group(2).split(",") if a.strip()]
        env = dict(zip(params, args))
        result = None
        for line in m.group(3).splitlines():
            line = line.strip()
            ret = re.fullmatch(r"return (?:isfinite\((\w+)\) \? )?(\w+)(?: : .*)?", line)
            if ret:
                result = env.get(ret.group(2))
                continue
            a = _ASSIGN.match(line)
            if not a:
                continue
            rhs = a.group(2)
            infix = re.fullmatch(r"\(?(\w+) ([-+*/^]) (\w+)\)?", rhs)
            call = re.fullmatch(r"([^\s(]+)\((.*)\)", rhs)
            if infix:
                op, operands = infix.group(2), [infix.group(1), infix.group(3)]
            elif call:
                op, operands = call.group(1), _split_args(call.group(2))
            else:
                return None
            terms = []
            for t in operands:
                terms.append(env.get(t) or _constant(t) or t)
            if op in _INFIX and len(terms) == 2:
                env[a.group(1)] = f"({terms[0]} {op} {terms[1]})"
            elif op == "-" and len(terms) == 1:
                env[a.group(1)] = f"(-{terms[0]})"
            elif op in funcs:
                inner = render(op, terms, depth + 1)
                if inner is None:
                    return None
                env[a.group(1)] = inner
            else:
                env[a.group(1)] = f"{op}({', '.join(terms)})"
        return result

    m = funcs.get(component_id)
    if m is None:
        return None
    arity = len([a for a in m.group(2).split(",") if a.strip()])
    args = list(names or [])[:arity] + [f"a{i}" for i in range(len(names or []), arity)]
    expr = render(component_id, args)
    if expr and expr.startswith("(") and expr.endswith(")"):
        depth = 0
        for i, ch in enumerate(expr):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(expr) - 1:
                break
        else:
            expr = expr[1:-1]
    return expr


def _signals(bindings, prefix):
    out, seen = [], set()
    for i, b in enumerate(bindings):
        if isinstance(b, str):
            b = {"register": b, "kind": "float"}
        if not isinstance(b, dict):
            continue
        sig = signal(b, f"{prefix}{i}")
        if (sig["name"], sig["location"]) not in seen:
            seen.add((sig["name"], sig["location"]))
            out.append(sig)
    return out


def _pieces(programs, inputs):
    pieces = []
    for p in programs:
        guard = p.get("guards") or {}
        names = [inputs[i]["name"] for i in guard.get("input_indices", range(len(inputs))) if i < len(inputs)]
        piece = {"output": p.get("projection"), "guard": guard,
                 "expression": render_component(p.get("julia"), p.get("component_id"), names or None),
                 "component": p.get("component_id")}
        if p.get("path_signature"):
            piece["path_signature"] = p["path_signature"]
        pieces.append(piece)
    return pieces


def _render(pieces, default_output):
    if not pieces or not all(pc["expression"] for pc in pieces):
        return None
    lines = []
    for pc in pieces:
        out = pc.get("output") or default_output
        lines.append(f"{out} = {pc['expression']}")
    if len(pieces) > 1 and len({pc.get("output") for pc in pieces}) < len(pieces):
        lines = [f"{line}  [path {i}]" for i, line in enumerate(lines)]
    return "; ".join(lines)


def to_standard(node, detail, program):
    """``(item_key, data, confidence)`` for one recovered BIND function, or None.

    BIND's four admitted model kinds map onto standard model kinds:
    unified guarded function -> ``guarded_function``; connected control/state
    graph -> ``state_transition``; piecewise scalar -> ``piecewise``; piecewise
    outputs + persistent memory -> ``piecewise_memory``."""
    programs = detail.get("programs") or []
    if not programs:
        return None
    first, memory = programs[0], detail.get("memory") or {}
    ins = [b for p in programs for b in (p.get("input_bindings") or [])]
    outs = [p.get("output_binding") for p in programs if p.get("output_binding")]
    inputs, outputs = _signals(ins, "x"), _signals(outs, "y")
    checks = None

    if first.get("bind_ir"):
        guards = first.get("guards") or {}
        model = {"kind": "guarded_function", "domain": guards.get("domain"), "paths": guards.get("paths")}
        rendering, fmt = first["bind_ir"], "text"
    elif "root_domain" in memory:
        # One step of a state machine over registers and memory; the learned
        # numerical stages are pieces of it, not its interface.
        stages = _pieces(programs, [])
        model = {"kind": "state_transition", "root_domain": memory.get("root_domain"),
                 "control_graph": memory.get("control_graph"), "stages": stages}
        rendered = [f"{pc.get('output') or pc['component']} = {pc['expression']}" for pc in stages if pc["expression"]]
        rendering = (f"state' = step(state): connected control graph with {len(stages)} learned "
                     f"numerical stages: " + "; ".join(rendered)) if rendered else None
        fmt = "text"
        checks = memory.get("checks")
        inputs = outputs = []
    else:
        pieces = _pieces(programs, inputs)
        model = {"kind": "piecewise", "pieces": pieces}
        if memory:
            model.update(kind="piecewise_memory", modeled_regions=memory.get("modeled_regions"),
                         input_bounds=memory.get("input_bounds"), controls=memory.get("controls"))
        out_name = outputs[0]["name"] if outputs else "y"
        rendering = _render(pieces, out_name)
        fmt = "sympy" if rendering and len(pieces) == 1 else "text"
        if len(pieces) == 1 and rendering:
            rendering = f"{out_name} = {pieces[0]['expression']}"
    state = [{"name": "state", "type": "uint32", "location": "registers+memory"}]
    model = portable(dict(model, inputs=inputs or state, outputs=outputs or state))

    validation = {"status": node.get("state"), "scope": node.get("scope"),
                  "pieces": [p.get("validation") for p in programs if p.get("validation")],
                  "unresolved": detail.get("unresolved") or []}
    if checks is not None:
        validation["checks"] = checks
    if first.get("path_coverage"):
        validation["path_coverage"] = first["path_coverage"]
    data = {
        "model": model,
        "validation": portable(validation),
        "explanation": (f"BIND {model['kind'].replace('_', ' ')} model of `{node.get('label') or node['id']}`, "
                        f"validated against fresh executions of the original binary in its declared domain. "
                        f"{node.get('scope') or ''}").strip(),
    }
    if program and program.get("source"):
        data["programs"] = [{"language": "julia", "source": program["source"], "entry": "BINDProgram.evaluate",
                             "fidelity": "exact",
                             "notes": "BIND's standalone export: float32 and ARM register/memory semantics",
                             "sha256": hashlib.sha256(program["source"].encode()).hexdigest(),
                             "manifest": portable(program.get("manifest") or {})}]
    if rendering:
        data["recovered_expression"], data["expression_format"] = rendering, fmt
    return node["address"], data, 1.0 if node.get("state") == "recovered" else 0.5


# --------------------------------------------------------------------------- #
# Driving BIND
# --------------------------------------------------------------------------- #
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_profile(target_sha, roots):
    """A target-bound BIND profile (``*.bind.json``) for this binary, by digest."""
    import glob
    for root in roots:
        for pattern in ("*.bind.json", "*/*.bind.json", "*/*/*.bind.json", "artifacts/*/*/*.bind.json"):
            for path in sorted(glob.glob(os.path.join(root, pattern))):
                try:
                    with open(path) as f:
                        if json.load(f).get("target_sha256") == target_sha:
                            return path
                except (OSError, ValueError):
                    continue
    return None


class Session:
    """One headless BIND session (its dashboard server) for one binary."""

    def __init__(self, binary, profile, saved):
        env = dict(os.environ, XDG_STATE_HOME=STATE, XDG_CONFIG_HOME=os.path.join(STATE, "config"), HOME=STATE)
        if JULIA_DEPOT:
            # The trailing separator keeps Julia's bundled depot (its stdlib caches)
            # on the path; without it every precompiled package is rebuilt.
            env.update(JULIA_DEPOT_PATH=JULIA_DEPOT + os.pathsep, JULIA_PKG_OFFLINE="true")
        cmd = [os.path.join(BIND_DEPS, "bind-venv", "bin", "bind"), binary, "--project", profile,
               "--no-browser", "--port", "0"] + (["--view-saved"] if saved else []) \
            + (["--workers", WORKERS] if WORKERS else [])
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        self.url = None
        for line in self.proc.stdout:
            print(f"[bind] {line.rstrip()}", flush=True)
            if line.startswith("Dashboard:"):
                self.url = line.split()[1]
                break
        if not self.url:
            raise RuntimeError("BIND did not start a session (see the lines above)")

    def call(self, path, body=None):
        req = urllib.request.Request(self.url + path, method="GET" if body is None else "POST",
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Origin": self.url})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)

    def recover_all(self):
        status = self.call("/api/recovery", {"function_id": None})
        deadline = time.time() + TIMEOUT
        while status.get("busy") or status.get("status") == "starting":
            if time.time() > deadline:
                raise TimeoutError(f"BIND recovery exceeded {TIMEOUT:.0f}s")
            time.sleep(10)
            status = self.call("/api/recovery")
            print(f"[bind] {status.get('status')}: {str(status.get('message'))[:120]}", flush=True)
        return status

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def with_modelica(results, package):
    """Add the Modelica engineering view to each result that has one; say why
    not on the others. ``results`` is ``[(node, (key, data, confidence))]``."""
    models = {key: (node.get("label") or node["id"], data["model"]) for node, (key, data, _) in results}
    generated = modelica_export.generate(models, package)
    for node, (key, data, _) in results:
        mo = generated.get(key) or {"unsupported": "not translated"}
        if "source" in mo:
            data.setdefault("programs", []).append(mo)
        else:
            data["validation"]["modelica"] = f"not generated: {mo['unsupported']}"
    return results


def write_runtime_config():
    """BIND reads its FastDyn location from a config file; point it at BIND_DEPS."""
    path = os.path.join(STATE, "config", "bind", "runtime.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"schema_version": 1, "fastdyn_root": os.path.join(BIND_DEPS, "FastDyn")}, f)


@xbin.plugin(
    name="bind_recovery",
    category=CATEGORY,
    display_name="BIND numerical recovery",
    description="Recovers validated mathematical models (guarded paths + PySR-fitted numerics) of firmware functions.",
)
class BindRecovery:
    def on_new_binary(self, binary_path, requested_goals):
        if requested_goals and CATEGORY not in requested_goals:
            print(f"[bind] {CATEGORY} not requested; skipping")
            return
        if not (BIND_ROOT and BIND_DEPS and os.path.isdir(BIND_DEPS)):
            print("[bind] BIND is not configured: set BIND_ROOT and BIND_DEPS on the orchestrator (see README)")
            return
        target = sha256_file(binary_path)
        profile = find_profile(target, [os.path.dirname(binary_path), BIND_ROOT])
        if not profile:
            print(f"[bind] no BIND profile (*.bind.json) for sha256 {target[:16]}...; BIND needs an "
                  "execution recipe for a binary before it can recover anything. Skipping.")
            return
        print(f"[bind] {os.path.basename(binary_path)}: profile {profile}, mode {MODE}")
        write_runtime_config()
        session = Session(binary_path, profile, saved=(MODE == "saved"))
        try:
            if MODE != "saved":
                final = session.recover_all()
                print(f"[bind] recovery {final.get('status')}: {final.get('message')}")
            self.publish(session)
        finally:
            session.close()

    def publish(self, session):
        graph = session.call("/api/graph")
        nodes = graph.get("nodes", [])
        results = []
        for node in nodes:
            if node.get("state") != "recovered":
                continue
            fid = node["id"]
            detail = session.call(f"/api/functions?function_id={fid}")
            try:
                program = session.call(f"/api/export-julia?function_id={fid}")
            except urllib.error.HTTPError as e:
                print(f"[bind] {fid}: no Julia export ({e.code})")
                program = None
            try:
                result = to_standard(node, detail, program)
            except Exception as e:                      # one odd model must not drop the rest
                print(f"[bind] {fid}: cannot convert ({type(e).__name__}: {e})")
                continue
            if result:
                results.append((node, result))
        try:
            with_modelica(results, f"BIND_{str(graph.get('target_id', ''))[:12] or 'model'}")
        except Exception as e:                          # the exact models still go out
            print(f"[bind] Modelica generation failed ({type(e).__name__}: {e})")
        posted = sum(bool(xbin.post_result(item_key=key, data=data, confidence=conf))
                     for _, (key, data, conf) in results)
        modelica = sum(any(p.get("language") == "modelica" for p in data.get("programs", []))
                       for _, (_, data, _) in results)
        print(f"[bind] posted {posted} validated models, {modelica} with Modelica "
              f"({len(results)} recovered of {len(nodes)} functions)")


if __name__ == "__main__":
    xbin.start_worker()

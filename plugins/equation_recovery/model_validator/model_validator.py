"""Equation/model verifier: runs submitted executable programs unchanged and
chooses the experiments an original replay must decide.

What is checked, per candidate (``model``, each ``program`` and the
producer's ``validation`` stay distinct subjects):

``equation.program_binding`` (payload: one program)
    The program names the binary it was recovered from (its manifest's
    ``target_sha256``) and, when the payload carries ``sha256``, that digest
    is the source's. FAIL when either differs: the program is about other
    bytes, or not the program the producer described.
``equation.program_runs`` (payload: one program)
    The exact submitted source is loaded in its own installed runtime (BIND's
    Julia, unchanged: no parsing, rewriting or re-export) and its entry is
    invoked on the selected cases through the export's documented recipe
    (``piecewise_scalar`` and ``guarded_function``: ``evaluate(x...)`` in the
    model's input order; the guarded form binds them to its own registers).
    PASS records the outputs (raw float32 bits). ABSTAIN:
    ``CANDIDATE_RUNTIME_UNAVAILABLE`` (no runtime configured, or Modelica),
    ``EXPORT_INVOCATION_UNAVAILABLE`` (the interface has no documented
    recipe here: state graphs need a register/memory baseline),
    ``EXPORT_INVOCATION_FAILED`` (the launcher or runtime failed -- which
    side failed is recorded; a launcher error is never a behavioural FAIL).
``equation.original_replay`` (claim)
    The semantic check: the original function executed on the selected cases
    and compared with each program under its fidelity contract. BIND
    declares the seam (``bind.execution.FunctionExecutor``: capture /
    restore / execute) but ships no implementation, and the xBIN adapter
    exposes no replay; no endpoint is invented. ABSTAIN
    ``ORIGINAL_REPLAY_UNAVAILABLE``, with the cases chosen for it attached:
    seed cases from the model's domain (endpoints, zero, sign changes, guard
    bounds, seeded stratified draws; at most 64) ranked by the disagreement
    between candidates' own outputs, best 8 plus a quarter reserved for
    boundaries independent of disagreement. Producer validation is
    reported as producer-reported, never as independent evidence.
"""
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import tempfile

import xbin

from vreceipt import Clock, abstain, receipt

CATEGORY = "equation_recovery"
VERSION = "1"
MAX_SEEDS, TOP, RESERVED = 64, 8, 3
SEAM = ("bind.execution.FunctionExecutor (capture/restore/execute) is a protocol with no implementation, "
        "and the BIND adapter exposes saved models and exports only")


def julia_executable():
    """The operator's Julia: ``XBIN_JULIA``, else the one BIND's juliacall
    installed under ``BIND_DEPS``, else ``julia`` on PATH."""
    if os.environ.get("XBIN_JULIA"):
        return os.environ["XBIN_JULIA"] if os.path.exists(os.environ["XBIN_JULIA"]) else None
    deps = os.environ.get("BIND_DEPS")
    if deps:
        meta = os.path.join(deps, "bind-venv", "julia_env", "pyjuliapkg", "meta.json")
        try:
            exe = json.load(open(meta)).get("executable")
            if exe and os.path.exists(exe):
                return exe
        except (OSError, ValueError):
            pass
    return shutil.which("julia")


def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]


def bits(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def from_bits(u):
    return struct.unpack("<f", struct.pack("<I", u & 0xFFFFFFFF))[0]


def seed_cases(model, seed=0):
    """Typed float32 cases inside the model's declared domain."""
    inputs = (model or {}).get("inputs") or []
    n = len(inputs)
    if not n or any(i.get("type") != "float32" for i in inputs):
        return []
    box = [[None, None] for _ in range(n)]
    bounds = [((p or {}).get("guard") or {}).get("input_bounds") or [] for p in (model or {}).get("pieces") or []]
    dom = (model or {}).get("domain")
    if isinstance(dom, dict):
        dom = dom.get("input_bounds") or dom.get("bounds")
    if isinstance(dom, list) and all(isinstance(b, (list, tuple)) and len(b) == 2 for b in dom):
        bounds.append(dom)
    for bs in bounds:
        for k, b in enumerate(bs):
            if k < n and isinstance(b, (list, tuple)) and len(b) == 2:
                lo, hi = b
                box[k][0] = lo if box[k][0] is None or (lo is not None and lo < box[k][0]) else box[k][0]
                box[k][1] = hi if box[k][1] is None or (hi is not None and hi > box[k][1]) else box[k][1]
    box = [(lo if lo is not None else -1e3, hi if hi is not None else 1e3) for lo, hi in box]
    per = []
    for lo, hi in box:
        vals = {lo, hi, (lo + hi) / 2}
        if lo < 0 < hi:
            vals |= {0.0, min(1.0, hi), max(-1.0, lo)}
        for v in (lo, hi):
            vals |= {from_bits(bits(f32(v)) + d) for d in (-1, 1)}       # one representable step
        per.append(sorted(f32(v) for v in vals if lo <= f32(v) <= hi))
    rng = random.Random(seed)
    cases = [tuple(p[len(p) // 2] for p in per)]
    for k in range(n):                                   # vary one coordinate at a time from the centre
        for v in per[k]:
            c = list(cases[0])
            c[k] = v
            cases.append(tuple(c))
    cases.append(tuple(lo for lo, _ in box))
    cases.append(tuple(hi for _, hi in box))
    while len(cases) < MAX_SEEDS:                        # stratified draws
        s = len(cases) % 8
        cases.append(tuple(f32(lo + (hi - lo) * (s + rng.random()) / 8) for lo, hi in box))
    out, seen = [], set()
    for c in cases:
        c = tuple(f32(v) for v in c)
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out[:MAX_SEEDS]


DRIVER = r'''
include(ARGS[1]); using .BINDProgram
m = BINDProgram.MANIFEST
println("SHA ", get(m, "target_sha256", ""))
println("IFACE ", get(m, "interface", ""))
flush(stdout)
for line in eachline(ARGS[2])
    xs = [reinterpret(Float32, parse(UInt32, w; base=16)) for w in split(line)]
    try
        r = BINDProgram.evaluate(xs...)
        if r isa Real
            println("OK ", string(reinterpret(UInt32, Float32(r)); base=16))
        elseif r isa NamedTuple && haskey(r, :result) && r.result isa Real
            mem = haskey(r, :memory) ? sort([(Int(k), v) for (k, v) in r.memory]) : []
            println("VAL ", string(reinterpret(UInt32, Float32(r.result)); base=16), " mem=", repr(mem))
        else
            println("VAL ", repr(r))
        end
    catch e
        println("ERR ", replace(sprint(showerror, e), "\n" => " ")[1:min(end, 200)])
    end
end
'''


def run_julia(exe, source, cases, timeout):
    """``{"sha", "interface", "results": [("ok", bits)|("err", msg)|("val", repr)], "error"}``."""
    with tempfile.TemporaryDirectory(prefix="xbin-julia-") as d:
        prog, drv, inp = (os.path.join(d, n) for n in ("bind_program.jl", "driver.jl", "cases.txt"))
        open(prog, "w").write(source)
        open(drv, "w").write(DRIVER)
        open(inp, "w").write("".join(" ".join(f"{bits(v):x}" for v in c) + "\n" for c in cases))
        env = dict(os.environ, JULIA_DEPOT_PATH=os.path.join(d, "depot"), JULIA_NUM_THREADS="1",
                   JULIA_PKG_OFFLINE="true")
        try:
            p = subprocess.run([exe, "--startup-file=no", "--history-file=no", drv, prog, inp], env=env,
                               capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"error": f"runtime timed out after {timeout:.0f}s", "results": []}
        except OSError as e:
            return {"error": f"runtime did not start: {e}", "results": []}
    out = {"results": [], "error": None, "sha": None, "interface": None}
    for line in p.stdout.splitlines():
        tag, _, rest = line.partition(" ")
        if tag == "SHA":
            out["sha"] = rest.strip()
        elif tag == "IFACE":
            out["interface"] = rest.strip()
        elif tag == "OK":
            out["results"].append(("ok", int(rest, 16)))
        elif tag == "ERR":
            out["results"].append(("err", rest))
        elif tag == "VAL":
            out["results"].append(("val", rest))
    if out["sha"] is None:
        out["error"] = "the program did not load: " + (p.stderr.strip().splitlines() or ["no output"])[-1][:300]
    return out


def disagreement(outputs, cases):
    """Rank case indices by the largest spread between candidates' outputs
    (selection only: never a verdict)."""
    scores = []
    for i in range(len(cases)):
        vals = [o[i] for o in outputs if i < len(o)]
        flag, spread = 0, 0.0
        oks = [from_bits(v) for t, v in vals if t == "ok"]
        if len({t for t, _ in vals}) > 1 or len({v for t, v in vals if t == "val"}) > 1 or \
                (len({v for t, v in vals if t == "ok"}) > 1 and any(x != x for x in oks)):
            flag = 1                                     # categorical: error vs value, or NaN class
        finite = [x for x in oks if x == x and abs(x) != float("inf")]
        if len(finite) > 1:
            spread = (max(finite) - min(finite)) / max(1e-6, 1e-5 * max(abs(x) for x in finite))
        scores.append((flag, spread, i))
    return sorted(scores, reverse=True)


def select(cases, outputs):
    ranked = disagreement(outputs, cases) if len(outputs) > 1 else []
    top = [i for f, s, i in ranked if f or s > 0][:TOP]
    reserved = [i for i in range(min(len(cases), 2 + len(cases[0]) * 3 if cases else 0)) if i not in top][:RESERVED]
    return top, reserved, {i: (f, s) for f, s, i in ranked}


def check_item(binary_id, entry, candidates, julia=None, timeout=60.0):
    """``candidates``: ``[(hid, data)]``. Returns ``[(hid, verdict, receipt)]``."""
    clock = Clock()
    out, runs = [], []                     # runs: (hid, program index, outputs)
    model_cases = None
    for hid, data in candidates:
        data = data or {}
        if model_cases is None and data.get("model"):
            model_cases = seed_cases(data["model"])
    cases = model_cases or []
    for hid, data in candidates:
        data = data or {}
        for i, prog in enumerate(data.get("programs") or []):
            src = prog.get("source") or ""
            digest = hashlib.sha256(src.encode()).hexdigest()
            lang = str(prog.get("language", "")).lower()
            loc = {"program": i, "language": lang, "source_sha256": digest}
            common = dict(scope="payload", locator=loc,
                          inputs={"source_sha256": digest, "entry": prog.get("entry"), "binary": binary_id})
            manifest = prog.get("manifest") or {}
            target = manifest.get("target_sha256")
            if prog.get("sha256") and prog["sha256"] != digest:
                out.append((hid, "FAIL", receipt(
                    "equation.program_binding", VERSION, "the program is the one described, for this binary",
                    "metadata_exact", "contradiction", f"the payload's sha256 {prog['sha256'][:12]}... is not the "
                    f"source's {digest[:12]}...", "SOURCE_DIGEST_MISMATCH", **common)))
            elif target and binary_id and target != binary_id:
                out.append((hid, "FAIL", receipt(
                    "equation.program_binding", VERSION, "the program is the one described, for this binary",
                    "metadata_exact", "contradiction", f"the program was exported for {target[:12]}..., not this "
                    f"binary ({binary_id[:12]}...)", "PROGRAM_FOR_OTHER_BINARY", **common)))
            elif target:
                out.append((hid, "PASS", receipt(
                    "equation.program_binding", VERSION, "the program is the one described, for this binary",
                    "metadata_exact", "support", f"the program's manifest names this binary ({target[:12]}...)",
                    "BOUND_TO_BINARY", **common)))
            if lang != "julia":
                out.append((hid, "ABSTAIN", abstain(
                    "equation.program_runs", VERSION, "the program runs in its own runtime",
                    "CANDIDATE_RUNTIME_UNAVAILABLE", f"no configured {lang or 'unknown'} runtime (a Modelica "
                    "compiler is not installed for verification)", method="execution", **common)))
                continue
            if julia is None:
                out.append((hid, "ABSTAIN", abstain(
                    "equation.program_runs", VERSION, "the program runs in its own runtime",
                    "CANDIDATE_RUNTIME_UNAVAILABLE", "no Julia runtime: set XBIN_JULIA or mount BIND_DEPS",
                    method="execution", **common)))
                continue
            iface = ((data.get("model") or {}).get("kind"))
            run_cases = cases if iface in ("piecewise", "guarded_function") else []
            r = run_julia(julia, src, run_cases, timeout)
            if r.get("error"):
                out.append((hid, "ABSTAIN", abstain(
                    "equation.program_runs", VERSION, "the program runs in its own runtime",
                    "EXPORT_INVOCATION_FAILED", f"candidate side: {r['error']}", method="execution", **common)))
                continue
            if r["interface"] not in ("piecewise_scalar", "guarded_function"):
                out.append((hid, "ABSTAIN", abstain(
                    "equation.program_runs", VERSION, "the program runs in its own runtime",
                    "EXPORT_INVOCATION_UNAVAILABLE", f"the program loads (interface `{r['interface']}`), but that "
                    "interface needs a register/memory baseline no recipe here supplies", method="execution",
                    coverage={"loaded": True, "manifest_target": r["sha"]}, **common)))
                continue
            errs = sum(1 for t, _ in r["results"] if t == "err")
            runs.append((hid, i, r["results"]))
            if run_cases and errs == len(run_cases):
                out.append((hid, "ABSTAIN", abstain(
                    "equation.program_runs", VERSION, "the program runs in its own runtime", "EXPORT_RAISES",
                    f"the program loads but raises on all {errs} in-domain cases: {r['results'][0][1]}",
                    method="execution", coverage={"loaded": True}, **common)))
                continue
            out.append((hid, "PASS", receipt(
                "equation.program_runs", VERSION, "the program runs in its own runtime", "execution", "support",
                f"loaded unchanged in Julia and evaluated on {len(run_cases)} in-domain cases"
                + (f" ({errs} raised domain errors)" if errs else ""), "PROGRAM_RUNS",
                witness={"cases": [[hex(bits(v)) for v in c] for c in run_cases[:16]],
                         "outputs": [(t, hex(v) if t == "ok" else v) for t, v in r["results"][:16]]},
                assumptions=["the export's evaluate(args...) takes the model's inputs in order as float32; a "
                             "guarded_function export binds them to registers itself (sp=0, fpscr=0, empty memory)"],
                **common)))
    top, reserved, scores = select(cases, [o for _, _, o in runs]) if cases else ([], [], {})
    chosen = [{"inputs": [f"{v!r}" for v in cases[i]], "disagreement": scores.get(i, (0, 0.0))[1],
               "categorical": bool(scores.get(i, (0, 0))[0]), "why": "disagreement"} for i in top] + \
             [{"inputs": [f"{v!r}" for v in cases[i]], "why": "reserved boundary/novelty"} for i in reserved]
    for hid, data in candidates:
        v = (data or {}).get("validation")
        out.append((hid, "ABSTAIN", abstain(
            "equation.original_replay", VERSION, "the model's programs reproduce the original function",
            "ORIGINAL_REPLAY_UNAVAILABLE", f"fresh execution of the original is not exposed: {SEAM}",
            method="execution",
            coverage={"selected_cases": chosen, "candidate_programs_run": len(runs), "seed_cases": len(cases),
                      "producer_validation": {"reported_by": "producer", "independent": False,
                                              "status": (v or {}).get("status") if isinstance(v, dict) else None}},
            inputs={"entry": entry, "binary": binary_id})))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


@xbin.plugin(name="model_validator", category=CATEGORY, display_name="Model Validator",
             description="Runs submitted model programs unchanged in their own runtime (BIND Julia), checks they "
                         "are bound to this binary, and selects the cases an original replay must decide.",
             is_validator=True)
class ModelValidator:
    def __init__(self):
        self.julia = julia_executable()

    def on_verify(self, task):
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        try:
            entry = int(str(task.item_key), 16)
        except ValueError:
            entry = task.item_key
        rows = check_item(task.binary_id, entry, [(h["id"], h.get("data")) for h in hyps], self.julia,
                          timeout=max(10.0, task.check_seconds))
        for hid, verdict, r in rows:
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()

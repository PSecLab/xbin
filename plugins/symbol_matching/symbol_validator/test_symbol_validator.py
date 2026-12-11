"""Name checks against the system C library's symbol tables (aliases count).
Runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/symbol_matching/symbol_validator
"""
import glob
import os
import sys
import types

import pytest

pytest.importorskip("elftools")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

LIBC = (glob.glob("/lib/*-linux-gnu/libc.so.6") + [None])[0]
if LIBC is None:
    pytest.skip("needs a glibc", allow_module_level=True)

import vnames  # noqa: E402
from velf import ElfFacts  # noqa: E402


@pytest.fixture(scope="module")
def facts():
    return ElfFacts.open(LIBC)


def test_aliases_pass_others_fail(facts):
    va = facts.exports["malloc"][0]["address"]
    names = facts.symbols_at[va]
    rows = vnames.check_name(facts, va, [(n, {"known_function": n}) for n in names]
                             + [("free", {"known_function": "free"})])
    got = {hid: (v, r) for hid, v, r in rows}
    assert all(got[n][0] == "PASS" for n in names)
    v, r = got["free"]
    assert v == "FAIL" and not r["conditional"] and r["witness"]["claimed_elsewhere"]


def test_signature_mismatch_is_conditional_and_no_reference_abstains(facts):
    va = facts.exports["malloc"][0]["address"]
    _, v, r = vnames.check_name(facts, va, [("h", {"known_function": "free"})], "signature_matching")[0]
    assert v == "FAIL" and r["conditional"]
    _, v, r = vnames.check_name(facts, 0x10, [("h", {"known_function": "free"})], "signature_matching")[0]
    assert v == "ABSTAIN" and r["reason_code"] == "REFERENCE_UNAVAILABLE"
    _, v, r = vnames.check_name(facts, 0x10, [("h", {"known_function": "free"})])[0]
    assert r["reason_code"] == "NO_SYMBOL"


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="needs /bin/ls")
def test_a_plt_stub_is_named_by_its_import():
    from vcheck import _open
    f = ElfFacts.open("/bin/ls")
    _, dec, _, _ = _open("/bin/ls")
    f.resolve_plt(dec)
    name, va = next(((n, v["plt"]) for n, v in sorted(f.imports.items()) if v["plt"]), (None, None))
    if va is None:
        pytest.skip("/bin/ls has no PLT stubs")
    got = {hid: v for hid, v, _ in vnames.check_name(f, va, [("malloc", {"known_function": name}),
                                                            ("junk", {"known_function": "_Direct3DCreate8@4"})])}
    assert got == {"malloc": "PASS", "junk": "FAIL"}

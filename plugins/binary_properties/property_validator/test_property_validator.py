"""Header checks against the system's /bin/ls (Debian: PIE, stripped, hardened).
Runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/binary_properties/property_validator
"""
import struct
import os
import sys
import types

import pytest

pytest.importorskip("elftools")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

if not os.path.exists("/bin/ls"):
    pytest.skip("needs /bin/ls", allow_module_level=True)

import property_validator as pv  # noqa: E402
from vcheck import _open  # noqa: E402
from velf import ElfFacts  # noqa: E402


@pytest.fixture(scope="module")
def facts():
    return ElfFacts.open("/bin/ls")


def one(f, prop, value):
    return pv.check_property(f, prop, [("h", {"value": value})])[0]


def test_entry_matches_the_header(facts):
    with open("/bin/ls", "rb") as fh:
        e_entry = struct.unpack_from("<Q", fh.read(64), 24)[0]
    assert one(facts, "entry", hex(e_entry))[1] == "PASS"
    _, v, r = one(facts, "entry", hex(e_entry + 1))
    assert v == "FAIL" and not r["conditional"]


def test_exact_flags(facts):
    assert one(facts, "stripped", True)[1] == "PASS" and one(facts, "stripped", False)[1] == "FAIL"
    assert one(facts, "static", True)[1] == "FAIL" and one(facts, "debug_info", False)[1] == "PASS"
    assert one(facts, "pie", "true")[1] == "PASS"
    assert one(facts, "relro", facts_relro(facts))[1] == "PASS" and one(facts, "relro", "none")[1] == "FAIL"


def facts_relro(f):
    return pv.facts_value(f, "relro")[0]


def test_missing_hardening_symbol_contradicts_only_conditionally():
    py = "/usr/local/bin/python3.11"
    if not os.path.exists(py):
        pytest.skip("needs the base image's python")
    f = ElfFacts.open(py)
    if pv.facts_value(f, "canary")[0] is not False:
        pytest.skip("this python imports a canary symbol")
    _, v, r = one(f, "canary", True)
    assert v == "FAIL" and r["conditional"]


def test_descriptive_and_unsupported(facts):
    _, v, r = one(facts, "language", "c")
    assert v == "ABSTAIN" and r["reason_code"] == "NO_EXACT_SOURCE"
    _, v, r = one(facts, "os", "windows")
    assert v == "FAIL" and r["conditional"]


def test_pe_is_not_read(tmp_path):
    p = tmp_path / "a.exe"
    p.write_bytes(b"MZ" + bytes(126))
    assert _open(str(p))[3][0] == "UNSUPPORTED_FORMAT"

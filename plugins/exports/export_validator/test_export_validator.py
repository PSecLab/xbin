"""Export checks against the system C library (the verification base is
Debian x86-64). Runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/exports/export_validator
"""
import glob
import os
import sys
import types

import pytest

pytest.importorskip("elftools")
LIBC = (glob.glob("/lib/*-linux-gnu/libc.so.6") + glob.glob("/usr/lib/*-linux-gnu/libc.so.6") + [None])[0]
if LIBC is None:
    pytest.skip("needs a glibc", allow_module_level=True)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import export_validator as ev  # noqa: E402
from velf import ElfFacts  # noqa: E402


@pytest.fixture(scope="module")
def facts():
    return ElfFacts.open(LIBC)


def by(rows):
    return {(hid, r["check_id"]): (v, r) for hid, v, r in rows}


def test_address_kind_size(facts):
    row = facts.exports["malloc"][0]
    rows = by(ev.check_export(facts, "malloc", [
        ("good", {"address": hex(row["address"]), "kind": "function", "size": row["size"]}),
        ("moved", {"address": hex(row["address"] + 16)}),
        ("wrong", {"address": hex(row["address"]), "kind": "data", "size": row["size"] + 1})]))
    assert rows[("good", "exports.address")][0] == rows[("good", "exports.kind")][0] == "PASS"
    v, r = rows[("moved", "exports.address")]
    assert v == "FAIL" and r["reason_code"] == "DEFINED_ELSEWHERE"
    assert rows[("wrong", "exports.kind")][0] == rows[("wrong", "exports.size")][0] == "FAIL"


def test_undefined_and_versioned_names(facts):
    v, r = by(ev.check_export(facts, "no_such_export", [("h0", {"address": "0x1000"})]))[("h0", "exports.address")]
    assert v == "FAIL" and r["reason_code"] == "NOT_DEFINED"
    row = facts.exports["malloc"][0]
    assert by(ev.check_export(facts, "malloc@@GLIBC_2.2.5", [("h0", {"address": hex(row["address"])})]))[
        ("h0", "exports.address")][0] == "PASS"

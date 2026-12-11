"""Import checks against the system's own dynamically linked binaries (the
verification base is Debian x86-64). Runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/imports/import_validator
"""
import os
import platform
import sys
import types

import pytest

pytest.importorskip("elftools")
if platform.machine() != "x86_64" or not os.path.exists("/bin/ls"):
    pytest.skip("needs an x86-64 glibc /bin/ls", allow_module_level=True)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import import_validator as iv  # noqa: E402
from vcheck import _open  # noqa: E402
from velf import ElfFacts  # noqa: E402


@pytest.fixture(scope="module")
def facts():
    _, dec, _, _ = _open("/bin/ls")
    return ElfFacts.open("/bin/ls").resolve_plt(dec)


def by(rows):
    return {(hid, r["check_id"]): (v, r) for hid, v, r in rows}


def test_present_and_absent(facts):
    res = by(iv.check_import(facts, "malloc", [("h0", {"name": "malloc"})]))
    assert res[("h0", "imports.present")][0] == "PASS"
    v, r = by(iv.check_import(facts, "definitely_not_imported", [("h0", {})]))[("h0", "imports.present")]
    assert v == "FAIL" and r["reason_code"] == "NOT_IMPORTED" and not r["conditional"]


def test_versioned_fields(facts):
    rows = by(iv.check_import(facts, "malloc", [
        ("good", {"library": "libc.so.6", "version": "GLIBC_2.2.5", "kind": "function"}),
        ("bad", {"library": "libm.so.6", "version": "GLIBC_2.34", "kind": "data"})]))
    for f in ("library", "version", "kind"):
        assert rows[("good", f"imports.{f}")][0] == "PASS"
        v, r = rows[("bad", f"imports.{f}")]
        assert v == "FAIL" and r["scope"] == {"kind": "field", "field": f}


def test_address_is_a_slot_or_the_plt_stub(facts):
    imp = facts.imports["malloc"]
    places = imp["slots"] + ([imp["plt"]] if imp["plt"] else [])
    rows = by(iv.check_import(facts, "malloc", [(f"h{i}", {"address": hex(p)}) for i, p in enumerate(places)]
                              + [("off", {"address": hex(places[0] + 1)})]))
    assert all(rows[(f"h{i}", "imports.address")][0] == "PASS" for i in range(len(places)))
    assert rows[("off", "imports.address")][0] == "FAIL"


def test_unversioned_library_abstains(facts):
    name = next((n for n, v in facts.imports.items() if v["version"] is None), None)
    if name is None:
        pytest.skip("every import of /bin/ls is versioned")
    v, r = by(iv.check_import(facts, name, [("h0", {"library": "libc.so.6"})]))[("h0", "imports.library")]
    assert v == "ABSTAIN" and r["reason_code"] == "NOT_RECORDED"

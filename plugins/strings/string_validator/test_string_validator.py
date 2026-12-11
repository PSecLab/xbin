"""Stored-bytes checks on a raw image. Runs without Docker or an orchestrator:

    docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \\
        python -m pytest plugins/strings/string_validator
"""
import os
import sys
import types

import pytest

pytest.importorskip("elftools")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "_bases", "verification")]
if "xbin" not in sys.modules:
    sys.modules["xbin"] = types.SimpleNamespace(plugin=lambda **_: (lambda cls: cls))

import string_validator as sv  # noqa: E402
from vcheck import attach  # noqa: E402
from vimage import Image  # noqa: E402

DATA = b"hello\0" + "wide".encode("utf-16-le") + b"\0\0" + b"prefix-and-more\0"
# 0x5000: lea rdi, [rip + 0xff9]  -> 0x6000 ("hello")
CODE = bytes.fromhex("488d3df90f0000") + b"\xc3"


@pytest.fixture(scope="module")
def env():
    img = Image.raw([(0x5000, CODE, "rx"), (0x6000, DATA, "r")])
    img.sections = [(".text", 0x5000, len(CODE), 6), (".rodata", 0x6000, len(DATA), 2)]
    return attach(img)


def by(rows):
    return {(hid, r["check_id"]): (v, r) for hid, v, r in rows}


def test_value_and_encoding(env):
    img, dec, _, _ = env
    rows = by(sv.check_string(img, dec, 0x6000, [("ok", {"value": "hello", "encoding": "ascii"}),
                                                 ("bad", {"value": "hellO", "encoding": "ascii"})]))
    assert rows[("ok", sv.CHECK)][0] == "PASS" and rows[("ok", sv.CHECK)][1]["witness"]["terminated"]
    v, r = rows[("bad", sv.CHECK)]
    assert v == "FAIL" and r["witness"]["first_difference"] == 4 and not r["conditional"]
    rows = by(sv.check_string(img, dec, 0x6006, [("w", {"value": "wide", "encoding": "utf16le"}),
                                                 ("a", {"value": "wide", "encoding": "ascii"})]))
    assert rows[("w", sv.CHECK)][0] == "PASS" and rows[("a", sv.CHECK)][0] == "FAIL"


def test_prefix_is_not_the_stored_string(env):
    img, dec, _, _ = env
    v, r = by(sv.check_string(img, dec, 0x6010, [("h", {"value": "prefix", "encoding": "ascii"})]))[("h", sv.CHECK)]
    assert v == "FAIL" and r["reason_code"] == "STRING_CONTINUES"


def test_unmapped_abstains_and_fields(env):
    img, dec, _, _ = env
    assert by(sv.check_string(img, dec, 0x9000, [("h", {"value": "x", "encoding": "ascii"})]))[
        ("h", sv.CHECK)][1]["reason_code"] == "NOT_MAPPED"
    rows = by(sv.check_string(img, dec, 0x6000, [("h", {"value": "hello", "encoding": "ascii", "section": ".data",
                                                        "referenced_by": ["0x5000"]})]))
    assert rows[("h", "strings.section")][0] == "FAIL"
    assert rows[("h", "strings.referenced_by")][0] == "PASS"

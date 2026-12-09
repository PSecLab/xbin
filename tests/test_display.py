"""Plugin-declared result presentation ([display.<category>] -> display.py).

The core knows no category's result_data schema: headlines, LLM prompts and
detail labels come from the plugins' manifests. Pure functions -- no Redis.
"""
import os
import sys

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(_REPO_ROOT, "src", "xbin_orchestrator"))
import display  # noqa: E402
from plugin_manifest import manifest_display  # noqa: E402

EXPLANATION = """## Summary of Functionality
Copies `n` bytes from **src** to dest.
Returns dest.

## Explanation
Long prose."""


def test_render_fills_fields():
    assert display.render("{name} ({size} bytes)", {"name": "main", "size": 256}) == "main (256 bytes)"


def test_render_requires_every_named_field():
    assert display.render("{name} — {missing}", {"name": "main"}) is None
    assert display.render("{name}", {"name": ""}) is None
    assert display.render("{name}", "not an object") is None


def test_render_requires_list_and_literal_braces():
    rule = "a {{literal}} brace"
    assert display.render(rule, {"x": 1}) == "a {literal} brace"
    assert display.render("fixed text", {"x": 1}, requires=["x"]) == "fixed text"
    assert display.render("fixed text", {"y": 1}, requires=["x"]) is None


def test_section_filter():
    data = {"notes": EXPLANATION}
    assert display.render("{notes|section:Summary of Functionality}", data) == \
        "Copies `n` bytes from src to dest. Returns dest."
    # Heading absent: the first prose line.
    assert display.render("{notes|section:Nope}", data) == "Copies `n` bytes from src to dest."
    assert display.render("{notes|section:X}", {"notes": "## Only\n## Headings"}) is None


def test_first_rule_that_renders_wins_and_fallbacks():
    spec = {"headline": [{"template": "{a} — {b}", "requires": []},
                         {"template": "{a}", "requires": []}]}
    assert display.headline(spec, {"a": "x", "b": "y"}) == "x — y"
    assert display.headline(spec, {"a": "x"}) == "x"
    assert display.headline(spec, {"z": 1}) == '{"z": 1}'           # JSON preview
    assert display.headline({}, "plain string") == "plain string"
    assert display.prompt({}, {"a": "x"}) is None                   # nothing declared -> no LLM call


def test_details_declared_default_and_non_object():
    spec = {"details": [("name", "Identity"), ("tags", "Tags"), ("absent", "Absent")]}
    data = {"name": "main", "tags": ["a", "b"], "other": 1}
    assert display.details(spec, data) == [["Identity", "main"], ["Tags", "a, b"]]
    assert display.details({}, data) == [["name", "main"], ["tags", "a, b"], ["other", "1"]]
    assert display.details({}, "raw") == [["Result", "raw"]]
    long = display.details({}, {"blob": "x" * 5000})[0][1]
    assert len(long) == display.DETAIL_LIMIT


def test_resolve_prefers_the_producing_backend():
    specs = {"cat": [("first", {"headline": ["H1"], "details": [("f", "F")]}),
                     ("second", {"headline": ["H2"]})]}
    assert display.resolve(specs, "cat", "second")["headline"] == ["H2"]
    assert display.resolve(specs, "cat", "second")["details"] == [("f", "F")]   # sibling's
    assert display.resolve(specs, "cat", "unknown")["headline"] == ["H1"]
    assert display.resolve(specs, "other", "first") == {"headline": None, "prompt": None, "details": None}


def test_manifest_display_parsing_drops_malformed():
    parsed = manifest_display({"display": {
        "cat": {"headline": ["{a}", {"template": "t", "requires": "a"}, 3, {"nope": 1}, ""],
                "prompt": "{a}",
                "details": ["a", {"field": "b", "label": "B"}, {"label": "no field"}]},
        "empty": {},
        "bad": "not a table",
    }})
    assert parsed == {"cat": {
        "headline": [{"template": "{a}", "requires": []}, {"template": "t", "requires": ["a"]}],
        "prompt": [{"template": "{a}", "requires": []}],
        "details": [("a", "a"), ("b", "B")],
    }}
    assert manifest_display({}) == {}

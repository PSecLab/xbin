"""Plugin build contexts get the SDK regardless of the working directory.

The orchestrator used to look for `src/`, `pyproject.toml` and `README.md`
relative to its cwd, so launching it from anywhere but the repo root built
every plugin without the SDK -- silently.
"""
import os

from xbin_orchestrator import main as orch


def test_stage_sdk_ignores_cwd(tmp_path, monkeypatch):
    elsewhere = tmp_path / "elsewhere"
    build = tmp_path / "build"
    elsewhere.mkdir()
    build.mkdir()
    monkeypatch.chdir(elsewhere)

    orch._stage_sdk(str(build))

    src = build / "src"
    assert (src / "xbin" / "sdk.py").is_file()
    assert (src / "xbin" / "__init__.py").is_file()
    assert (src / "xbin_orchestrator" / "orchestrator_pb2.py").is_file()
    assert (src / "libxbin" / "client.py").is_file()
    assert (build / "pyproject.toml").is_file()
    assert (build / "README.md").is_file()
    assert not list(src.rglob("__pycache__"))

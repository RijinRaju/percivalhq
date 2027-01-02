"""The `percival` package is a thin alias, released together with percivalhq at the same version."""
import json
import tomllib
from pathlib import Path

from percivalhq import __version__

ROOT = Path(__file__).parent.parent


def project(path: str) -> dict:
    return tomllib.loads((ROOT / path).read_text(encoding="utf-8"))["project"]


def test_every_version_matches():
    alias = project("packages/percival/pyproject.toml")
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    versions = {project("pyproject.toml")["version"], alias["version"], server["version"],
                *(p["version"] for p in server["packages"])}
    assert versions == {__version__}
    assert alias["dependencies"] == [f"percivalhq=={__version__}"]


def test_alias_runs_the_same_command():
    alias = project("packages/percival/pyproject.toml")
    assert alias["scripts"]["percival"] == project("pyproject.toml")["scripts"]["percivalhq"]

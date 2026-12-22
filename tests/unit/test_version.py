"""Package and PyPI metadata report the same version."""

from __future__ import annotations

import tomllib
from pathlib import Path

import signalpilot


def test_versions_agree() -> None:
    pyproject = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text())
    assert signalpilot.__version__ == "1.2.0"
    assert pyproject["project"]["version"] == signalpilot.__version__

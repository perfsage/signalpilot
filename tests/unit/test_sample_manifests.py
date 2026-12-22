"""Every Python program embedded in the sample scenarios must compile."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

import pytest
import yaml

SAMPLES = Path(__file__).resolve().parents[2] / "deploy" / "samples"


def _scripts(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        command = node.get("command")
        if isinstance(command, list) and command[:2] == ["python3", "-c"]:
            yield command[2]
        for key, value in node.items():
            if str(key).endswith(".py"):
                yield value
            yield from _scripts(value)
    elif isinstance(node, list):
        for item in node:
            yield from _scripts(item)


@pytest.mark.parametrize("manifest", sorted(SAMPLES.glob("*.yaml")), ids=lambda path: path.name)
def test_embedded_python_compiles(manifest: Path) -> None:
    for document in yaml.safe_load_all(manifest.read_text(encoding="utf-8")):
        for index, source in enumerate(_scripts(document)):
            compile(source, f"{manifest.name}:{document['metadata']['name']}:{index}", "exec")

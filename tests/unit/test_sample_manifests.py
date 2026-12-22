"""Every Python program embedded in the sample scenarios must compile."""
from __future__ import annotations

import http.server
import io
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


def test_latency_sample_exports_each_request_once_per_cumulative_bucket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    documents = yaml.safe_load_all((SAMPLES / "15-latency-prometheus.yaml").read_text(encoding="utf-8"))
    source = next(script for document in documents for script in _scripts(document))

    class _NoServer:
        def __init__(self, *args: object) -> None:
            pass

        def serve_forever(self) -> None:
            pass

    monkeypatch.setattr(http.server, "HTTPServer", _NoServer)
    app: dict[str, Any] = {"__name__": "latency_sample"}
    exec(compile(source, "15-latency-prometheus.yaml", "exec"), app)
    app["record"](0.01)
    app["record"](2.4)

    handler = app["Handler"].__new__(app["Handler"])
    handler.path = "/metrics"
    handler.wfile = io.BytesIO()
    handler.send_response = handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    handler.do_GET()

    exported = dict(
        line.rsplit(" ", 1) for line in handler.wfile.getvalue().decode().splitlines() if not line.startswith("#")
    )
    assert exported['http_request_duration_seconds_bucket{le="0.01"}'] == "1"
    assert exported['http_request_duration_seconds_bucket{le="1.0"}'] == "1"
    assert exported['http_request_duration_seconds_bucket{le="10.0"}'] == "2"
    assert exported['http_request_duration_seconds_bucket{le="+Inf"}'] == "2"

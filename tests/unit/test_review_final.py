"""Final re-review: diagnostic query safety, coverage visibility, redaction and credential reset."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from signalpilot.analysis.window import TimeWindow
from signalpilot.cli import app
from signalpilot.collectors.logs import LogsCollector, WindowLogs
from signalpilot.collectors.prometheus import (
    REDACTED_URL,
    PrometheusCollector,
    split_userinfo,
)
from signalpilot.collectors.registry import CollectorRegistry
from signalpilot.config import Settings, get_settings
from signalpilot.models import Analysis, SignalKind, SourceCoverage
from signalpilot.report.html import generate_html_report
from signalpilot.storage.config_store import load_user_config
from signalpilot.web.app import create_app
from tests.unit.conftest_k8s import ns

GET = "signalpilot.collectors.prometheus.httpx.get"
T0 = 1797948000.0


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


@pytest.fixture
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _response(result: list[dict[str, Any]]) -> MagicMock:
    resp = MagicMock(status_code=200, text="")
    resp.json.return_value = {"status": "success", "data": {"result": result}}
    return resp


def _is_diagnostic(query: str) -> bool:
    return query.startswith("count(")


def _throttle_and_diagnostic(diagnostic: MagicMock):
    def fake_get(url: str, params: dict[str, str], timeout: float) -> MagicMock:
        if _is_diagnostic(params["query"]):
            return diagnostic
        if "cfs_throttled" in params["query"]:
            return _response([{"metric": {"pod": "api-1"}, "values": [[T0, "0.5"]]}])
        return _response([])

    return fake_get


def _collect(fake_get: Any) -> tuple[PrometheusCollector, list, MagicMock]:
    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    with patch(GET, side_effect=fake_get) as get:
        signals = collector.collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
    return collector, signals, get


# ── 1 and 3: the unlabelled-metrics diagnostic ─────────────────────────────


def test_failing_diagnostic_keeps_signals_and_records_a_note() -> None:
    too_many = MagicMock(status_code=422, text="query processing would load too many samples")
    collector, signals, _ = _collect(_throttle_and_diagnostic(too_many))
    assert [s.kind for s in signals] == [SignalKind.CPU_THROTTLED]
    assert len(collector.notes) == 2
    for note in collector.notes:
        assert "could not check for unlabelled metrics" in note and "HTTP 422" in note


def test_failing_diagnostic_does_not_degrade_the_collection() -> None:
    registry = CollectorRegistry(Settings())
    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    registry.register(collector)
    too_many = MagicMock(status_code=422, text="too many samples")
    with patch(GET, side_effect=_throttle_and_diagnostic(too_many)):
        result = registry.collect_all(
            "shop", "api", since_ts=T0, until_ts=T0 + 1800, require_core=False,
            pod_selector=MagicMock(),
        )
    assert result.errors == [] and result.failed == []
    assert result.signals
    assert result.notes["prometheus"]


def test_diagnostic_is_one_instant_count_per_metric_at_window_end() -> None:
    _, _, get = _collect(_throttle_and_diagnostic(_response([])))
    calls = [c for c in get.call_args_list if _is_diagnostic(c.kwargs["params"]["query"])]
    assert [c.kwargs["params"]["query"] for c in calls] == [
        f'count({metric}{{namespace="shop",pod=""}})'
        for metric in (
            "http_requests_total", "requests_total",
            "http_request_duration_seconds_bucket", "request_duration_seconds_bucket",
        )
    ]
    assert all(c.args[0].endswith("/api/v1/query") for c in calls)
    assert all(c.kwargs["params"]["time"] == f"{T0 + 1800:.3f}" for c in calls)


def test_note_does_not_claim_the_series_belong_to_the_deployment() -> None:
    found = _response([{"metric": {}, "value": [T0, "3"]}])
    collector, _, _ = _collect(_throttle_and_diagnostic(found))
    assert len(collector.notes) == 2
    for note in collector.notes:
        assert "series without a 'pod' label that cannot be attributed to any deployment" in note
        assert "'api'" not in note


def test_no_diagnostic_when_the_scoped_query_has_data() -> None:
    def fake_get(url: str, params: dict[str, str], timeout: float) -> MagicMock:
        assert not _is_diagnostic(params["query"])
        return _response([{"metric": {"pod": "api-1"}, "values": [[T0, "0.2"]]}])

    _collect(fake_get)


# ── 2: notes are visible without a window ──────────────────────────────────


def _analysis() -> Analysis:
    return Analysis(
        id="a1", ts=T(14), namespace="shop", deploy_change=None,
        source_coverage=[
            SourceCoverage(source="prometheus", status="partial", detail="latency note [/x]"),
            SourceCoverage(source="logs", status="failed", detail="boom"),
            SourceCoverage(source="events", status="ok", detail="all-good-detail"),
        ],
    )


def test_html_report_shows_partial_and_failed_coverage_without_window() -> None:
    html = generate_html_report(_analysis())
    assert "Coverage Notes" in html
    assert "latency note [/x]" in html and "boom" in html
    assert "all-good-detail" not in html
    assert "Analysis Window" not in html


def test_html_report_has_no_notes_section_when_everything_is_ok() -> None:
    clean = _analysis().model_copy(update={"source_coverage": []})
    assert "Coverage Notes" not in generate_html_report(clean)


@pytest.mark.parametrize("command", ["analyze", "gate"])
def test_console_prints_partial_and_failed_coverage(command: str) -> None:
    with patch("signalpilot.cli._run_analysis", return_value=_analysis()):
        result = CliRunner().invoke(app, [command, "shop"])
    assert result.exit_code == 0, result.exception
    assert "Prometheus partial: latency note [/x]" in result.output.replace("\n", " ")
    assert "logs failed: boom".lower() in result.output.lower()
    assert "all-good-detail" not in result.output


# ── 4: failed previous-log read ────────────────────────────────────────────


def test_failed_previous_read_makes_the_baseline_incomplete() -> None:
    def read(**kwargs: Any) -> str:
        if kwargs.get("previous"):
            raise RuntimeError("previous log gone")
        return "2026-12-22T14:05:00Z ERROR crash after restart"

    collector = LogsCollector(tail_lines=100)
    api = MagicMock()
    api.list_namespaced_pod.return_value = ns({"items": [{
        "metadata": {"name": "api-1"},
        "spec": {"containers": [{"name": "app"}]},
        "status": {"container_statuses": [{"name": "app", "restart_count": 1}]},
    }]})
    api.read_namespaced_pod_log.side_effect = read
    collector._api = api
    logs: WindowLogs = collector.collect_window(
        "shop", None, MagicMock(label_selector="app=api"),
        TimeWindow(T(13, 30), T(14)), TimeWindow(T(14), T(14, 30)), now=T(15),
    )
    assert logs.incomplete_window_text == "ERROR crash after restart"


# ── 5: URL redaction ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("url", "clean", "auth"),
    [
        ("http://prom:9090/p?x=a@b", "http://prom:9090/p?x=a@b", None),
        ("http://prom:9090/a@b", REDACTED_URL, None),
        ("http://u:p@prom:9090/p?x=a@b", "http://prom:9090/p?x=a@b", ("u", "p")),
        ("http://u:s3cr@t@prom:9090", "http://prom:9090", ("u", "s3cr@t")),
        ("u:p@prom:9090", "prom:9090", ("u", "p")),
        ("http://u:pa/ss@prom:9090", REDACTED_URL, None),
    ],
)
def test_split_userinfo_touches_only_the_netloc(
    url: str, clean: str, auth: tuple[str, str] | None
) -> None:
    assert split_userinfo(url) == (clean, auth)


# ── 6: clearing stored credentials ─────────────────────────────────────────

SECRET_URL = "http://admin:s3cret@prom.example:9090"
CLEAN_URL = "http://prom.example:9090"


@pytest.mark.parametrize("submitted", [{"prometheus_url": CLEAN_URL}, {}])
def test_clear_credentials_removes_them(data_dir: Path, submitted: dict[str, str]) -> None:
    client = TestClient(create_app())
    client.post("/api/settings", json={"prometheus_url": SECRET_URL})
    response = client.post(
        "/api/settings", json={**submitted, "clear_prometheus_credentials": True}
    )
    assert response.status_code == 200
    assert load_user_config(data_dir).prometheus_url == CLEAN_URL


def test_settings_form_offers_and_sends_the_clear_checkbox(data_dir: Path) -> None:
    page = TestClient(create_app()).get("/").text
    assert 'type="checkbox" id="clear-prom-creds"' in page
    assert "payload.clear_prometheus_credentials = true" in page

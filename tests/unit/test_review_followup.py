"""Re-review follow-ups: rollback, per-container baselines, flat baselines, labels, credentials."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from signalpilot.analysis.logs import cluster_logs
from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.sizing import NamespaceSizingReport
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import collect_for_window
from signalpilot.cli import app
from signalpilot.collectors.logs import LogsCollector, WindowLogs
from signalpilot.collectors.prometheus import PrometheusCollector, PrometheusQueryError
from signalpilot.collectors.registry import CollectorRegistry
from signalpilot.config import Settings, get_settings
from signalpilot.detect.regression import detect_regressions
from signalpilot.models import Severity, Signal, SignalKind, SignalSource, Target
from signalpilot.rca.rules import RcaContext, rule_image_pull_error
from signalpilot.report.html import generate_html_report
from signalpilot.storage.config_store import load_user_config
from signalpilot.web.app import create_app
from tests.unit.conftest_k8s import ns

GET = "signalpilot.collectors.prometheus.httpx.get"
T0 = 1797948000.0


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


BASELINE = TimeWindow(T(13, 30), T(14))
WINDOW = TimeWindow(T(14), T(14, 30))


@pytest.fixture
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


# ── 1: image pull rollback ─────────────────────────────────────────────────


def test_image_pull_error_without_rollout_offers_no_rollback() -> None:
    signal = Signal(
        ts=T(14), source=SignalSource.KUBE_API, kind=SignalKind.IMAGE_PULL_ERROR,
        severity=Severity.CRITICAL, target=Target(kind="Pod", namespace="shop", name="api-1"),
        message="ImagePullBackOff",
    )
    (finding,) = rule_image_pull_error(RcaContext([signal], [], [], None, "shop", "api"))
    assert [f.kind for f in finding.fixes] == ["info"]
    assert not any("rollout undo" in (f.kubectl_snippet or "") for f in finding.fixes)


# ── 2: baseline completeness per container ─────────────────────────────────


def _collect_window_logs(logs_by_container: dict[str, list[str]]) -> WindowLogs:
    collector = LogsCollector(tail_lines=5)
    api = MagicMock()
    api.list_namespaced_pod.return_value = ns({"items": [{
        "metadata": {"name": "api-1"},
        "spec": {"containers": [{"name": c} for c in logs_by_container]},
    }]})
    api.read_namespaced_pod_log.side_effect = lambda **kw: "\n".join(logs_by_container[kw["container"]])
    collector._api = api
    return collector.collect_window(
        "shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15)
    )


CHATTY = [f"2026-12-22T14:{i:02d}:00Z ERROR cache miss storm" for i in range(1, 6)]
QUIET = [
    "2026-12-22T13:40:00Z INFO server started",
    "2026-12-22T14:10:00Z ERROR database connection refused",
]


def test_only_truncated_containers_have_incomplete_baselines() -> None:
    logs = _collect_window_logs({"chatty": CHATTY, "quiet": QUIET})
    assert logs.truncated is True
    assert logs.incomplete_window_text.splitlines() == ["ERROR cache miss storm"] * 5


def test_truncated_container_reaching_baseline_start_is_complete() -> None:
    lines = ["2026-12-22T13:30:00Z INFO boundary", *CHATTY[:4]]
    logs = _collect_window_logs({"chatty": lines})
    assert logs.truncated is True
    assert logs.incomplete_window_text == ""


def test_new_error_is_detected_next_to_a_truncated_container() -> None:
    logs = _collect_window_logs({"chatty": CHATTY, "quiet": QUIET})
    clusters = cluster_logs(
        logs.baseline_text, logs.window_text, incomplete_after_logs=logs.incomplete_window_text
    )
    new = {c.template: c.is_new for c in clusters}
    assert new["ERROR database connection refused"] is True
    assert new["ERROR cache miss storm"] is False


def test_template_also_seen_in_a_complete_container_stays_new() -> None:
    clusters = cluster_logs(
        "INFO ok", "ERROR boom\nERROR boom", incomplete_after_logs="ERROR boom"
    )
    (cluster,) = [c for c in clusters if c.template == "ERROR boom"]
    assert cluster.is_new is True
    assert cluster.count_after == 2


def test_pipeline_keeps_new_detection_for_complete_containers(data_dir: Path) -> None:
    logs = _collect_window_logs({"chatty": CHATTY, "quiet": QUIET})
    registry = MagicMock()
    registry.registered_names.return_value = ["events"]
    registry.unavailable = {}
    registry.prometheus_tried_urls = []
    registry.collect_all.return_value.signals = []
    registry.collect_all.return_value.errors = []
    registry.collect_all.return_value.failed = []
    registry.collect_all.return_value.succeeded = ["events"]
    registry.collect_all.return_value.notes = {}
    log_collector = MagicMock()
    log_collector.collect_window.return_value = logs
    collected = collect_for_window(
        "shop", None, WINDOW, BASELINE, settings=Settings(), pod_selector=MagicMock(),
        registry=registry, logs=log_collector, now=T(14, 31),
    )
    assert {c.source: c.status for c in collected.coverage}["logs"] == "partial"
    with (
        patch("kubernetes.config.load_incluster_config"),
        patch("kubernetes.config.load_kube_config"),
        patch("kubernetes.client.CoreV1Api"),
        patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector"),
        patch("signalpilot.collectors.registry.CollectorRegistry.register_defaults"),
        patch("signalpilot.analysis.window_collect.collect_for_window", return_value=collected),
        patch("signalpilot.topology.TopologyBuilder.build"),
    ):
        analysis = AnalysisPipeline().run(
            AnalysisOptions(namespace="shop", window=WINDOW, persist=False), quiet=True
        )
    (finding,) = [f for f in analysis.findings if f.rule_id == "code_regression"]
    templates = [e.template for e in finding.evidence if e.type == "log_cluster"]
    assert templates == ["ERROR database connection refused"]


# ── 3: flat baselines ──────────────────────────────────────────────────────


def _metric(kind: SignalKind, value: float) -> list[Signal]:
    return [
        Signal(
            ts=T(14), source=SignalSource.PROMETHEUS, kind=kind, severity=Severity.INFO,
            target=Target(kind="Pod", namespace="shop", name="api-1"), value=value, message="m",
        )
        for _ in range(5)
    ]


@pytest.mark.parametrize(
    ("kind", "before", "after", "regression"),
    [
        (SignalKind.MEM_WORKING_SET, 500 * 1024**2, 511 * 1024**2, False),
        (SignalKind.LATENCY_P95, 2.00, 2.06, False),
        (SignalKind.LATENCY_P95, 2.00, 2.50, True),
        (SignalKind.ERROR_RATE, 0.0, 0.02, True),
    ],
)
def test_flat_baseline_needs_relative_change_unless_it_was_zero(
    kind: SignalKind, before: float, after: float, regression: bool
) -> None:
    (window,) = detect_regressions(_metric(kind, before), _metric(kind, after))
    assert window.is_regression is regression


# ── 4: metrics without a pod label ─────────────────────────────────────────


def _response(result: list[dict[str, Any]]) -> MagicMock:
    resp = MagicMock(status_code=200, text="")
    resp.json.return_value = {"status": "success", "data": {"result": result}}
    return resp


def _fake_prometheus(namespace_wide_metric: dict[str, str]):
    def fake_get(url: str, params: dict[str, str], timeout: float) -> MagicMock:
        query = params["query"]
        if 'pod=""' in query and "pod" in namespace_wide_metric:
            return _response([])
        app_metric = "http_requests_total" in query or "request_duration" in query
        if app_metric and "pod=~" not in query:
            sample: dict[str, Any] = (
                {"values": [[T0, "0.2"]]} if url.endswith("query_range") else {"value": [T0, "0.2"]}
            )
            return _response([{"metric": namespace_wide_metric, **sample}])
        return _response([])

    return fake_get


def _collect_with_notes(metric: dict[str, str]) -> PrometheusCollector:
    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    with patch(GET, side_effect=_fake_prometheus(metric)):
        signals = collector.collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
    assert signals == []
    return collector


def test_missing_pod_label_is_noted() -> None:
    notes = _collect_with_notes({}).notes
    assert len(notes) == 2
    assert all("without a 'pod' label" in n for n in notes)
    assert notes[0].startswith("error rate") and notes[1].startswith("latency")


def test_other_workloads_with_pod_labels_are_not_reported_as_missing_labels() -> None:
    assert _collect_with_notes({"pod": "web-1"}).notes == []


@pytest.mark.parametrize("window", [TimeWindow(T(14), T(14, 30)), None])
def test_note_reaches_coverage_without_degrading(data_dir: Path, window: TimeWindow | None) -> None:
    def register(self: CollectorRegistry, **kwargs: Any) -> None:
        collector = PrometheusCollector(Settings())
        collector._base_url = "http://prom:9090"
        self.register(collector)

    with (
        patch(GET, side_effect=_fake_prometheus({})),
        patch("kubernetes.config.load_incluster_config"),
        patch("kubernetes.config.load_kube_config"),
        patch("kubernetes.client.CoreV1Api"),
        patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector"),
        patch(
            "signalpilot.collectors.registry.CollectorRegistry.register_defaults",
            autospec=True, side_effect=register,
        ),
        patch("signalpilot.collectors.logs.LogsCollector.collect_combined", return_value=({}, [])),
        patch(
            "signalpilot.collectors.logs.LogsCollector.collect_window",
            return_value=WindowLogs("a", "b", [], False, []),
        ),
        patch("signalpilot.collectors.deploy.get_deploy_change", return_value=None),
        patch("signalpilot.topology.TopologyBuilder.build"),
    ):
        analysis = AnalysisPipeline().run(
            AnalysisOptions(namespace="shop", deployment="api", window=window, persist=False),
            quiet=True,
        )
    coverage = {c.source: c for c in analysis.source_coverage}["prometheus"]
    assert coverage.status == "partial"
    assert "without a 'pod' label" in coverage.detail
    assert analysis.degraded is False
    assert analysis.collection_errors == []


# ── 5: credentials in the Prometheus URL ───────────────────────────────────

SECRET_URL = "http://admin:s3cr@t@prom.example:9090/"
CLEAN_URL = "http://prom.example:9090"


def test_credentials_are_sent_as_auth_and_never_in_the_url() -> None:
    collector = PrometheusCollector(Settings(prometheus_url=SECRET_URL))
    with patch(GET, return_value=_response([])) as get:
        assert collector.is_available()
        collector.query("up")
    for call in get.call_args_list:
        assert call.args[0].startswith(f"{CLEAN_URL}/api/")
        assert call.kwargs["auth"] == ("admin", "s3cr@t")


@pytest.mark.parametrize(
    "failure",
    [httpx.ConnectError("refused"), MagicMock(status_code=401, text="denied")],
)
def test_credentials_are_absent_from_errors_coverage_and_logs(
    failure: Any, caplog: pytest.LogCaptureFixture
) -> None:
    kwargs = {"side_effect": failure} if isinstance(failure, Exception) else {"return_value": failure}
    registry = CollectorRegistry(Settings(prometheus_url=SECRET_URL))
    with patch(GET, **kwargs):
        collector = PrometheusCollector(Settings(prometheus_url=SECRET_URL))
        assert not collector.is_available()
        with pytest.raises(PrometheusQueryError) as unavailable:
            collector.collect("shop")
        collector._base_url = CLEAN_URL
        with pytest.raises(PrometheusQueryError) as failed_query:
            collector.query("up")
        for other in ("kube_api.KubeApiCollector", "events.EventsCollector",
                      "metrics_server.MetricsServerCollector", "network.NetworkCollector",
                      "cadvisor.CAdvisorCollector"):
            patch(f"signalpilot.collectors.{other}.is_available", return_value=False).start()
        try:
            registry.register_defaults(include_logs=False)
        finally:
            patch.stopall()
    texts = [
        str(unavailable.value), str(failed_query.value), caplog.text,
        *registry.unavailable.values(), *registry.prometheus_tried_urls,
    ]
    assert registry.unavailable
    assert not any("s3cr" in t or "admin" in t for t in texts)


def test_config_show_and_settings_api_hide_credentials_and_keep_them_on_save(data_dir: Path) -> None:
    client = TestClient(create_app())
    assert client.post("/api/settings", json={"prometheus_url": SECRET_URL}).status_code == 200
    shown = client.get("/api/settings").json()["prometheus_url"]
    assert shown == CLEAN_URL + "/"
    cli = CliRunner().invoke(app, ["config", "show"])
    assert "prom.example" in cli.output and "s3cr" not in cli.output
    # The dashboard posts back what it was shown; that must not erase the stored credentials.
    assert client.post("/api/settings", json={"prometheus_url": shown}).status_code == 200
    assert load_user_config(data_dir).prometheus_url == SECRET_URL


def test_report_has_no_credentials(data_dir: Path) -> None:
    from signalpilot.models import Analysis, SourceCoverage

    collector = PrometheusCollector(Settings(prometheus_url=SECRET_URL))
    with patch(GET, side_effect=httpx.ConnectError("refused")):
        collector.is_available()
    analysis = Analysis(
        id="a1", ts=T(14), namespace="shop", deploy_change=None,
        collection_errors=[f"prometheus: {collector.unavailable_reason}"],
        source_coverage=[SourceCoverage(
            source="prometheus", status="failed", detail=collector.unavailable_reason or ""
        )],
    )
    assert "s3cr" not in analysis.model_dump_json() + generate_html_report(analysis)


# ── 6: Rich markup in the sizing title ─────────────────────────────────────


def test_sizing_title_escapes_namespace() -> None:
    recommendation = MagicMock(
        deployment="api", container="app", mem_request=None, cpu_request=None,
        recommended_mem_request="64Mi", recommended_cpu_request="100m", rationale="r",
    )
    recommendation.urgency.value = "low"
    report = MagicMock(spec=NamespaceSizingReport)
    report.warnings, report.recommendations, report.metrics_available = [], [recommendation], True
    with patch("signalpilot.analysis.sizing.scan_namespace_sizing", return_value=report):
        result = CliRunner().invoke(app, ["size", "[/x]"])
    assert result.exit_code == 0, result.exception
    assert "[/x]" in result.output

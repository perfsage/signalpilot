"""Release blockers from the 1.1 review: latency rule, Prometheus outage, HTML escaping."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock, patch

import httpx
import pytest

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection, collect_for_window
from signalpilot.collectors.logs import WindowLogs
from signalpilot.collectors.prometheus import COMMON_PROMETHEUS_URLS
from signalpilot.collectors.registry import CollectorRegistry, InsufficientDataError
from signalpilot.config import Settings, get_settings
from signalpilot.detect.regression import detect_regressions
from signalpilot.integrations.gate import gate_check
from signalpilot.models import (
    Analysis,
    Finding,
    LogCluster,
    RegressionWindow,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)
from signalpilot.rca.rules import RcaContext, rule_latency_spike
from signalpilot.report.html import generate_html_report

GET = "signalpilot.collectors.prometheus.httpx.get"
_COLLECTORS = "signalpilot.collectors"
OTHER_COLLECTORS = (
    f"{_COLLECTORS}.metrics_server.MetricsServerCollector",
    f"{_COLLECTORS}.network.NetworkCollector",
    f"{_COLLECTORS}.cadvisor.CAdvisorCollector",
)


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


def _signal(kind: SignalKind, value: float, ts: datetime = T(14, 5)) -> Signal:
    return Signal(
        ts=ts, source=SignalSource.PROMETHEUS, kind=kind, severity=Severity.INFO,
        target=Target(kind="Deployment", namespace="shop", name="api"), value=value, message="m",
    )


def _ctx(
    signals: Optional[list[Signal]] = None,
    regressions: Optional[list[RegressionWindow]] = None,
    clusters: Optional[list[LogCluster]] = None,
) -> RcaContext:
    return RcaContext(
        signals=signals or [], log_clusters=clusters or [], regressions=regressions or [],
        deploy_change=None, namespace="shop", deployment="api",
    )


def _p95(before: float, after: float) -> RegressionWindow:
    return RegressionWindow(
        metric="latency_p95", before_mean=before, after_mean=after,
        pct_change=(after - before) / before, z_score=9.0 if after > before else -9.0,
        is_regression=True,
    )


def _cluster(template: str) -> LogCluster:
    return LogCluster(fingerprint="f", template=template, count_before=0, count_after=3, is_new=True)


class TestLatencyRule:
    def test_healthy_latency_gives_no_finding(self) -> None:
        assert rule_latency_spike(_ctx([_signal(SignalKind.LATENCY_P95, 0.005)])) == []

    def test_improvement_gives_no_finding(self) -> None:
        ctx = _ctx([_signal(SignalKind.LATENCY_P95, 0.005)], [_p95(0.5, 0.005)])
        assert rule_latency_spike(ctx) == []
        assert ctx.has_regression("latency_p95") is None

    def test_real_regression_gives_finding_without_claiming_logs(self) -> None:
        ctx = _ctx([_signal(SignalKind.LATENCY_P95, 0.4)], [_p95(0.1, 0.4)])
        (finding,) = rule_latency_spike(ctx)
        assert "rose from 100ms to 400ms" in finding.title
        assert "logs" not in finding.title.lower()
        assert "Log patterns" not in finding.explanation

    def test_peak_above_threshold_gives_finding(self) -> None:
        (finding,) = rule_latency_spike(_ctx([_signal(SignalKind.LATENCY_P95, 2.5)]))
        assert "2500ms" in finding.title
        assert Settings().latency_p95_threshold_s == 1.0

    def test_slow_log_cluster_gives_finding_but_plain_warning_does_not(self) -> None:
        assert rule_latency_spike(_ctx(clusters=[_cluster("WARN deprecated API used")])) == []
        (finding,) = rule_latency_spike(_ctx(clusters=[_cluster("slow request took <*>")]))
        assert "log" in finding.title.lower()

    def test_detector_does_not_call_an_improvement_a_regression(self) -> None:
        before = [_signal(SignalKind.LATENCY_P95, v) for v in (0.50, 0.51, 0.49, 0.50)]
        after = [_signal(SignalKind.LATENCY_P95, v) for v in (0.05, 0.05, 0.06)]
        (window,) = detect_regressions(before, after)
        assert window.is_regression is False


@pytest.fixture
def quiet_defaults() -> Iterator[None]:
    """Only kube_api and events are available; Prometheus behaviour comes from httpx."""
    patches = [patch(f"{name}.is_available", return_value=False) for name in OTHER_COLLECTORS]
    for name in ("kube_api.KubeApiCollector", "events.EventsCollector"):
        patches.append(patch(f"{_COLLECTORS}.{name}.is_available", return_value=True))
        patches.append(patch(f"{_COLLECTORS}.{name}.collect", return_value=[]))
    for p in patches:
        p.start()
    yield
    for p in patches:
        p.stop()


def _registry(url: Optional[str]) -> CollectorRegistry:
    registry = CollectorRegistry(Settings(prometheus_url=url))
    registry.register_defaults(include_logs=False)
    return registry


def _collect(registry: CollectorRegistry, now: datetime) -> WindowCollection:
    logs = MagicMock()
    logs.collect_window.return_value = WindowLogs("a", "b", [], False, [])
    return collect_for_window(
        "shop", None, TimeWindow(T(14), T(14, 10)), TimeWindow(T(13, 50), T(14)),
        settings=Settings(), pod_selector=MagicMock(), registry=registry, logs=logs, now=now,
    )


@pytest.mark.usefixtures("quiet_defaults")
class TestPrometheusOutage:
    URL = "http://prom.example:9090"

    def test_configured_url_is_not_replaced_by_common_addresses(self) -> None:
        with patch(GET, side_effect=httpx.ConnectError("refused")) as get:
            registry = _registry(self.URL)
            result = registry.collect_all("shop", pod_selector=MagicMock())
        assert [c.args[0] for c in get.call_args_list] == [f"{self.URL}/api/v1/query"]
        assert "prometheus" in result.failed
        (error,) = result.errors
        assert self.URL in error and "refused" in error

    def test_non_200_names_status(self) -> None:
        with patch(GET, return_value=MagicMock(status_code=503)):
            result = _registry(self.URL).collect_all("shop", pod_selector=MagicMock())
        assert "HTTP 503" in result.errors[0]

    def test_window_coverage_is_failed_and_degraded(self) -> None:
        with patch(GET, side_effect=httpx.ConnectError("refused")):
            out = _collect(_registry(self.URL), now=T(14, 12))
        coverage = {c.source: c for c in out.coverage}["prometheus"]
        assert coverage.status == "failed"
        assert self.URL in coverage.detail
        assert out.degraded is True

    def test_unconfigured_and_not_found_is_skipped_not_degraded(self) -> None:
        with patch(GET, side_effect=httpx.ConnectError("refused")):
            out = _collect(_registry(None), now=T(14, 12))
        assert {c.source: c.status for c in out.coverage}["prometheus"] == "skipped"
        assert out.degraded is False
        assert out.errors == []

    @pytest.mark.parametrize("url", [None, "http://prom.example:9090"])
    def test_historical_window_error_lists_urls_tried(self, url: Optional[str]) -> None:
        with patch(GET, side_effect=httpx.ConnectError("refused")):
            registry = _registry(url)
            with pytest.raises(InsufficientDataError) as exc_info:
                _collect(registry, now=T(17))
        for tried in [url] if url else COMMON_PROMETHEUS_URLS:
            assert tried in str(exc_info.value)
        assert "tried:" in str(exc_info.value)

    def test_deploy_mode_is_degraded_and_gate_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
        monkeypatch.setenv("SIGNALPILOT_PROMETHEUS_URL", self.URL)
        get_settings.cache_clear()
        try:
            with (
                patch(GET, side_effect=httpx.ConnectError("refused")),
                patch("kubernetes.config.load_incluster_config"),
                patch("kubernetes.config.load_kube_config"),
                patch("kubernetes.client.CoreV1Api"),
                patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector"),
                patch(
                    "signalpilot.collectors.logs.LogsCollector.collect_combined",
                    return_value=({}, []),
                ),
                patch("signalpilot.topology.TopologyBuilder.build"),
            ):
                analysis = AnalysisPipeline().run(
                    AnalysisOptions(namespace="shop", persist=False), quiet=True
                )
        finally:
            get_settings.cache_clear()
        assert analysis.degraded is True
        assert any(self.URL in e for e in analysis.collection_errors)
        assert gate_check(analysis, Severity.HIGH) is True  # no findings; degraded fails the gate


def test_report_escapes_log_templates_event_messages_and_names() -> None:
    payload = '<img src=x onerror="alert(1)">'
    event = Signal(
        ts=T(14), source=SignalSource.EVENTS, kind=SignalKind.EVENT, severity=Severity.HIGH,
        target=Target(kind="Pod", namespace="shop", name="api-1"), message=f"event {payload}",
    )
    finding = Finding(
        id="f1", title=f"title {payload}", severity=Severity.HIGH, confidence=0.9, blast_radius=0.0,
        target=Target(kind="Pod", namespace="shop", name="api-1"),
        evidence=[event, _cluster(f"template {payload}")], explanation=f"explanation {payload}",
    )
    html = generate_html_report(Analysis(
        id="a1", ts=T(14), namespace=payload, deploy_change=None, findings=[finding],
    ))
    assert "<img src=x" not in html
    for text in ("title", "explanation", "event", "template"):
        assert f"{text} &lt;img src=x" in html
    assert '<img src="data:image/' in html

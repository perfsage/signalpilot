"""Important findings from the 1.1 review: wording, log failures, zero baselines, scoping, events."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.exceptions import ApiException

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection, collect_for_window
from signalpilot.collectors.events import EventsCollector
from signalpilot.collectors.logs import LogsCollector, WindowLogs
from signalpilot.collectors.prometheus import PrometheusCollector
from signalpilot.collectors.registry import CollectionResult
from signalpilot.config import Settings, get_settings
from signalpilot.detect.regression import detect_regressions
from signalpilot.models import (
    Analysis,
    AnalysisWindow,
    DeployChange,
    LogCluster,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)
from signalpilot.narrate.template import generate_narrative
from signalpilot.rca.rules import RcaContext, rule_code_regression
from signalpilot.report.html import generate_html_report
from tests.unit.conftest_k8s import ns

T0 = 1797948000.0  # 2026-12-22T14:00:00Z
GET = "signalpilot.collectors.prometheus.httpx.get"


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


WINDOW = TimeWindow(T(14), T(14, 30))
BASELINE = TimeWindow(T(13, 30), T(14))
ANALYSIS_WINDOW = AnalysisWindow(
    start=WINDOW.start, end=WINDOW.end,
    baseline_start=BASELINE.start, baseline_end=BASELINE.end, step_s=15,
)


def _cluster() -> LogCluster:
    return LogCluster(
        fingerprint="f", template="ERROR payment failed", count_before=0, count_after=3, is_new=True,
    )


def _ctx(deploy_change: Optional[DeployChange]) -> RcaContext:
    return RcaContext(
        signals=[], log_clusters=[_cluster()], regressions=[],
        deploy_change=deploy_change, namespace="shop", deployment="api",
    )


# ── 4: wording and rollback outside a deploy ───────────────────────────────


def test_code_regression_without_rollout_is_neutral_and_offers_no_rollback() -> None:
    (finding,) = rule_code_regression(_ctx(None))
    assert "deploy" not in finding.title.lower()
    assert "after deploy" not in finding.explanation.lower()
    assert "in the analysis window" in finding.title
    assert [f.kind for f in finding.fixes] == ["info"]


def test_code_regression_with_rollout_still_offers_rollback() -> None:
    change = DeployChange(
        deployment="api", namespace="shop", from_revision="1", to_revision="2", deploy_time=T(14, 5),
    )
    (finding,) = rule_code_regression(_ctx(change))
    assert "after deploy" in finding.title
    assert "rollback" in [f.kind for f in finding.fixes]


def test_window_narrative_and_report_do_not_speak_of_a_deployment() -> None:
    analysis = Analysis(
        id="a1", ts=T(15), namespace="shop", deploy_change=None, window=ANALYSIS_WINDOW
    )
    narrative = generate_narrative(analysis)
    assert "window 2026-12-22 14:00 → 2026-12-22 14:30 UTC" in narrative
    assert "deployment appears healthy" not in narrative
    html = generate_html_report(analysis)
    assert "Deployment Healthy" not in html
    assert "this deployment appears healthy" not in html


def _logs_mock(logs: WindowLogs) -> MagicMock:
    collector = MagicMock()
    collector.collect_window.return_value = logs
    return collector


def _collect(logs: WindowLogs, signals: Optional[list[Signal]] = None) -> WindowCollection:
    registry = MagicMock()
    registry.registered_names.return_value = ["events", "prometheus"]
    registry.unavailable = {}
    registry.prometheus_tried_urls = []
    registry.collect_all.return_value = CollectionResult(
        signals=signals or [], succeeded=["events", "prometheus"]
    )
    return collect_for_window(
        "shop", "api", WINDOW, BASELINE, settings=Settings(), pod_selector=MagicMock(),
        registry=registry, logs=_logs_mock(logs), now=T(17),
    )


@pytest.mark.parametrize(
    ("logs", "reliable"),
    [
        (WindowLogs("INFO ok", "ERROR x", [], False, []), True),
        (WindowLogs("", "ERROR x", [], False, []), False),
        (WindowLogs("INFO ok", "ERROR x", [], True, []), False),
    ],
)
def test_baseline_reliability(logs: WindowLogs, reliable: bool) -> None:
    out = _collect(logs)
    assert out.baseline_reliable is reliable
    detail = {c.source: c.detail for c in out.coverage}["logs"]
    assert ("new-pattern detection skipped" in detail) is not reliable


def test_unreliable_baseline_marks_nothing_as_new(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    collected = WindowCollection(
        window=ANALYSIS_WINDOW, rca_signals=[], timeline_signals=[], baseline_logs="",
        window_logs="ERROR payment failed\nERROR payment failed", coverage=[], errors=[],
        succeeded=["events"], degraded=False, baseline_reliable=False,
    )
    try:
        with (
            patch("kubernetes.config.load_incluster_config"),
            patch("kubernetes.config.load_kube_config"),
            patch("kubernetes.client.CoreV1Api"),
            patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector"),
            patch("signalpilot.collectors.registry.CollectorRegistry.register_defaults"),
            patch(
                "signalpilot.analysis.window_collect.collect_for_window", return_value=collected
            ),
            patch("signalpilot.topology.TopologyBuilder.build"),
        ):
            analysis = AnalysisPipeline().run(
                AnalysisOptions(namespace="shop", window=WINDOW, persist=False), quiet=True
            )
    finally:
        get_settings.cache_clear()
    assert analysis.log_clusters
    assert not any(c.is_new for c in analysis.log_clusters)
    assert not any(f.rule_id == "code_regression" for f in analysis.findings)


# ── 5: per-container log failures ──────────────────────────────────────────


def _log_collector(read: Callable[..., str], containers: list[str]) -> LogsCollector:
    collector = LogsCollector(tail_lines=100)
    api = MagicMock()
    api.list_namespaced_pod.return_value = ns({"items": [{
        "metadata": {"name": "api-1"}, "spec": {"containers": [{"name": c} for c in containers]},
    }]})
    api.read_namespaced_pod_log.side_effect = read
    collector._api = api
    return collector


def _window_logs(errors: dict[str, ApiException]) -> WindowLogs:
    def read(**kwargs: Any) -> str:
        if kwargs["container"] in errors:
            raise errors[kwargs["container"]]
        return "2026-12-22T14:10:00Z INFO ok"

    collector = _log_collector(read, ["app", "sidecar"])
    return collector.collect_window(
        "shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15)
    )


def test_one_waiting_container_is_partial_but_not_degraded() -> None:
    logs = _window_logs({"sidecar": ApiException(status=400, reason="waiting to start")})
    assert logs.degraded is False
    out = _collect(logs)
    assert {c.source: c.status for c in out.coverage}["logs"] == "partial"
    assert out.degraded is False
    assert out.errors == []


@pytest.mark.parametrize(
    "errors",
    [
        {"sidecar": ApiException(status=403, reason="Forbidden")},
        {"sidecar": ApiException(status=500, reason="Internal")},
        {
            "app": ApiException(status=400, reason="waiting to start"),
            "sidecar": ApiException(status=400, reason="waiting to start"),
        },
    ],
)
def test_unexpected_or_total_log_failure_degrades(errors: dict[str, ApiException]) -> None:
    out = _collect(_window_logs(errors))
    assert out.degraded is True
    assert any(e.startswith("logs: api-1/sidecar") for e in out.errors)


# ── 6: regressions from zero ───────────────────────────────────────────────


def _response(result: list[dict[str, Any]]) -> MagicMock:
    resp = MagicMock(status_code=200, text="")
    resp.json.return_value = {"status": "success", "data": {"result": result}}
    return resp


def _range_signals(marker: str, values: list[str]) -> list[Signal]:
    series = [{
        "metric": {"pod": "api-7d9f8-abcde", "container": "app"},
        "values": [[T0 + 15 * i, v] for i, v in enumerate(values)],
    }]

    def fake_get(url: str, params: dict[str, str], timeout: float) -> MagicMock:
        return _response(series if marker in params["query"] else [])

    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    with patch(GET, side_effect=fake_get):
        return collector.collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)


@pytest.mark.parametrize(
    "marker", ["cfs_throttled", "http_requests_total", "request_duration_seconds_bucket"]
)
def test_range_mode_keeps_zero_samples(marker: str) -> None:
    signals = _range_signals(marker, ["0", "0.005"])
    assert {s.value for s in signals} == {0.0, 0.005}
    assert all(s.severity == Severity.INFO for s in signals)


def test_instant_mode_still_skips_tiny_values() -> None:
    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    tiny = [{"metric": {"pod": "api-1", "container": "app"}, "value": [T0, "0.005"]}]

    def fake_get(url: str, params: dict[str, str], timeout: float) -> MagicMock:
        return _response(tiny if "cfs_throttled" in params["query"] else [])

    with patch(GET, side_effect=fake_get):
        assert collector.collect("shop", "api") == []


def test_error_ratio_query_yields_zero_when_there_are_no_5xx_series() -> None:
    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    with patch(GET, return_value=_response([])) as get:
        collector.collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
    queries = [c.kwargs["params"]["query"] for c in get.call_args_list]
    ratio = next(q for q in queries if "http_requests_total" in q)
    assert " or 0 * sum by (pod) (rate(http_requests_total{" in ratio


def _metric(kind: SignalKind, values: list[float]) -> list[Signal]:
    return [
        Signal(
            ts=T(14), source=SignalSource.PROMETHEUS, kind=kind, severity=Severity.INFO,
            target=Target(kind="Pod", namespace="shop", name="api-1"), value=v, message="m",
        )
        for v in values
    ]


@pytest.mark.parametrize(
    ("kind", "before", "after"),
    [
        (SignalKind.ERROR_RATE, 0.0, 0.05),
        (SignalKind.CPU_THROTTLED, 0.0, 0.2),
        (SignalKind.LATENCY_P95, 0.1, 0.3),
    ],
)
def test_flat_baseline_regression(kind: SignalKind, before: float, after: float) -> None:
    (window,) = detect_regressions(_metric(kind, [before] * 10), _metric(kind, [after] * 10))
    assert window.is_regression is True
    assert window.pct_change < 100


@pytest.mark.parametrize(("before", "after"), [(0.0, 0.0), (0.05, 0.05), (0.0, 0.005), (0.05, 0.0)])
def test_flat_baseline_without_meaningful_increase(before: float, after: float) -> None:
    (window,) = detect_regressions(
        _metric(SignalKind.ERROR_RATE, [before] * 10), _metric(SignalKind.ERROR_RATE, [after] * 10)
    )
    assert window.is_regression is False


def test_error_burst_on_mostly_zero_window_is_not_discarded_as_outliers() -> None:
    (window,) = detect_regressions(
        _metric(SignalKind.ERROR_RATE, [0.0] * 20),
        _metric(SignalKind.ERROR_RATE, [0.0] * 16 + [0.5] * 4),
    )
    assert window.after_mean == pytest.approx(0.1)
    assert window.is_regression is True


# ── 7: deployment scoping ──────────────────────────────────────────────────


def test_error_rate_and_latency_queries_are_scoped_to_the_deployment() -> None:
    collector = PrometheusCollector(Settings())
    collector._base_url = "http://prom:9090"
    with patch(GET, return_value=_response([])) as get:
        collector.collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
    queries = [c.kwargs["params"]["query"] for c in get.call_args_list]
    selector = '{namespace="shop", pod=~"api-.*"}'
    assert (
        "histogram_quantile(0.95, sum by (le, pod) "
        f"(rate(http_request_duration_seconds_bucket{selector}[60s])))"
    ) in queries
    ratio = next(q for q in queries if "http_requests_total" in q)
    assert ratio.count('pod=~"api-.*"') == 3


def test_latency_signal_is_named_after_the_deployment() -> None:
    signals = _range_signals("request_duration_seconds_bucket", ["0.2"])
    assert {s.target.name for s in signals} == {"api"}


# ── 8: events that overlap the window ──────────────────────────────────────


def _event(first: str, last: str) -> SimpleNamespace:
    return ns({
        "type": "Warning", "reason": "BackOff", "message": "back-off restarting",
        "first_timestamp": first, "last_timestamp": last,
        "involved_object": {"kind": "Pod", "name": "api-1"},
    })


def _events(events: list[SimpleNamespace]) -> list[Signal]:
    collector = EventsCollector()
    api = MagicMock()
    api.list_namespaced_event.return_value = SimpleNamespace(items=events)
    collector._api = api
    return collector.collect("shop", since_ts=BASELINE.start.timestamp(), until_ts=T(14, 30).timestamp())


def test_event_started_in_window_and_still_repeating_is_kept() -> None:
    (signal,) = _events([_event("2026-12-22T14:10:00Z", "2026-12-22T15:45:00Z")])
    assert signal.ts == T(14, 10)
    assert signal.labels == {
        "first_seen": "2026-12-22T14:10:00+00:00", "last_seen": "2026-12-22T15:45:00+00:00",
    }
    assert "last seen 2026-12-22T15:45:00+00:00" in signal.message


def test_events_entirely_outside_are_dropped() -> None:
    assert _events([
        _event("2026-12-22T14:40:00Z", "2026-12-22T15:00:00Z"),
        _event("2026-12-22T12:00:00Z", "2026-12-22T12:30:00Z"),
    ]) == []


def test_event_spanning_the_whole_window_reaches_the_rules() -> None:
    signals = _events([_event("2026-12-22T13:40:00Z", "2026-12-22T15:45:00Z")])
    out = _collect(WindowLogs("a", "b", [], False, []), signals=signals)
    (rca,) = out.rca_signals
    assert rca.ts == WINDOW.start

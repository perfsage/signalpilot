"""Window collection: source selection, peak reduction and coverage."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from unittest.mock import MagicMock

import pytest

from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection, collect_for_window
from signalpilot.collectors.logs import WindowLogs
from signalpilot.collectors.registry import CollectionResult, InsufficientDataError
from signalpilot.config import Settings
from signalpilot.models import Severity, Signal, SignalKind, SignalSource, Target


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


WINDOW = TimeWindow(T(14), T(14, 30))
BASELINE = TimeWindow(T(13, 30), T(14))


def _sig(source: SignalSource, kind: SignalKind, ts: datetime, value: Optional[float] = None) -> Signal:
    return Signal(
        ts=ts, source=source, kind=kind, severity=Severity.HIGH,
        target=Target(kind="Pod", namespace="shop", name="api-1", container="app"),
        value=value, message="m",
    )


def _registry(names: list[str], result: CollectionResult) -> MagicMock:
    registry = MagicMock()
    registry.registered_names.return_value = names
    registry.collect_all.return_value = result
    registry.unavailable = {}
    registry.prometheus_tried_urls = []
    return registry


def _logs(window_logs: Optional[WindowLogs] = None, error: Optional[Exception] = None) -> MagicMock:
    logs = MagicMock()
    if error is not None:
        logs.collect_window.side_effect = error
    else:
        logs.collect_window.return_value = window_logs or WindowLogs(
            baseline_text="", window_text="", signals=[], truncated=False, failures=[]
        )
    return logs


def _run(
    registry: MagicMock,
    logs: MagicMock,
    now: datetime,
    window: TimeWindow = WINDOW,
    baseline: TimeWindow = BASELINE,
) -> WindowCollection:
    return collect_for_window(
        "shop", "api", window, baseline,
        settings=Settings(), pod_selector=MagicMock(), registry=registry, logs=logs, now=now,
    )


class TestHistoricalWindow:
    def test_skips_current_state_sources_and_reduces_prometheus_to_peaks(self) -> None:
        result = CollectionResult(
            signals=[
                _sig(SignalSource.PROMETHEUS, SignalKind.CPU_THROTTLED, T(13, 40), 0.9),
                _sig(SignalSource.PROMETHEUS, SignalKind.CPU_THROTTLED, T(14, 10), 0.4),
                _sig(SignalSource.PROMETHEUS, SignalKind.CPU_THROTTLED, T(14, 20), 0.6),
                _sig(SignalSource.EVENTS, SignalKind.EVENT, T(13, 45)),
                _sig(SignalSource.EVENTS, SignalKind.EVENT, T(14, 5)),
            ],
            succeeded=["prometheus", "events"],
        )
        registry = _registry(["kube_api", "events", "prometheus", "metrics_server"], result)
        out = _run(registry, _logs(), now=T(17))

        kwargs = registry.collect_all.call_args.kwargs
        assert kwargs["exclude"] == frozenset({"kube_api", "metrics_server", "cadvisor", "network"})
        assert kwargs["since_ts"] == BASELINE.start.timestamp()
        assert kwargs["until_ts"] == WINDOW.end.timestamp()
        assert [s.value for s in out.rca_signals if s.source == SignalSource.PROMETHEUS] == [0.6]
        assert [s.ts for s in out.rca_signals if s.source == SignalSource.EVENTS] == [T(14, 5)]
        assert len(out.timeline_signals) == 5
        coverage = {c.source: c for c in out.coverage}
        assert coverage["kube_api"].status == "skipped"
        assert coverage["metrics_server"].status == "skipped"
        assert coverage["prometheus"].status == "ok"
        assert coverage["prometheus"].detail == "range query, step 15s"
        assert coverage["events"].status == "partial"
        assert out.window.step_s == 15
        assert out.degraded is False

    def test_needs_prometheus(self) -> None:
        registry = _registry(["kube_api", "events"], CollectionResult())
        with pytest.raises(InsufficientDataError, match="needs Prometheus"):
            _run(registry, _logs(), now=T(17))
        registry.collect_all.assert_not_called()

    def test_a_sampled_load_test_run_does_not_need_prometheus(self) -> None:
        result = CollectionResult(signals=[_sig(SignalSource.EVENTS, SignalKind.EVENT, T(14, 5))], succeeded=["events"])
        registry = _registry(["kube_api", "events"], result)
        out = collect_for_window(
            "shop", "api", WINDOW, BASELINE, settings=Settings(), pod_selector=MagicMock(),
            registry=registry, logs=_logs(), now=T(17), sampled=True,
        )
        assert registry.collect_all.call_args.kwargs["exclude"] == frozenset(
            {"kube_api", "metrics_server", "cadvisor", "network"}
        )
        assert [s.ts for s in out.rca_signals] == [T(14, 5)]


class TestRecentWindow:
    SHORT = TimeWindow(T(14), T(14, 10))
    SHORT_BASELINE = TimeWindow(T(13, 50), T(14))

    def test_includes_current_state_sources(self) -> None:
        result = CollectionResult(
            signals=[_sig(SignalSource.KUBE_API, SignalKind.CRASH_LOOP, T(9))],
            succeeded=["kube_api", "events"],
        )
        registry = _registry(["kube_api", "events"], result)
        out = _run(registry, _logs(), now=T(14, 12), window=self.SHORT, baseline=self.SHORT_BASELINE)
        assert registry.collect_all.call_args.kwargs["exclude"] == frozenset()
        assert [s.kind for s in out.rca_signals] == [SignalKind.CRASH_LOOP]
        coverage = {c.source: c for c in out.coverage}
        assert coverage["kube_api"].status == "ok"
        assert coverage["prometheus"].status == "skipped"
        assert coverage["events"].status == "ok"

    def test_fails_when_prometheus_and_events_both_fail(self) -> None:
        result = CollectionResult(
            errors=["events: boom", "prometheus: down"],
            failed=["events", "prometheus"],
            succeeded=["kube_api"],
        )
        registry = _registry(["kube_api", "events", "prometheus"], result)
        with pytest.raises(InsufficientDataError, match="Prometheus or Kubernetes events"):
            _run(registry, _logs(), now=T(14, 12), window=self.SHORT, baseline=self.SHORT_BASELINE)


class TestLogsCoverage:
    def test_log_failures_mark_partial_and_degraded(self) -> None:
        registry = _registry(["events", "prometheus"], CollectionResult(succeeded=["events", "prometheus"]))
        window_logs = WindowLogs(
            baseline_text="a", window_text="b", signals=[], truncated=True, failures=["api-1/app: 404"],
            degraded=True,
        )
        out = _run(registry, _logs(window_logs), now=T(17))
        logs_coverage = {c.source: c for c in out.coverage}["logs"]
        assert logs_coverage.status == "partial"
        assert "tail limit" in logs_coverage.detail
        assert "api-1/app: 404" in logs_coverage.detail
        assert out.degraded is True
        assert (out.baseline_logs, out.window_logs) == ("a", "b")

    def test_log_exception_is_recorded(self) -> None:
        registry = _registry(["events", "prometheus"], CollectionResult(succeeded=["events", "prometheus"]))
        out = _run(registry, _logs(error=RuntimeError("api down")), now=T(17))
        assert {c.source: c.status for c in out.coverage}["logs"] == "failed"
        assert "logs: api down" in out.errors
        assert out.degraded is True

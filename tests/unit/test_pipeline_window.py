"""Pipeline window branch."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection
from signalpilot.config import get_settings
from signalpilot.models import (
    AnalysisWindow,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    SourceCoverage,
    Target,
)


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


WINDOW = TimeWindow(T(14), T(14, 30))
BASELINE = TimeWindow(T(13, 30), T(14))


def _cpu(ts: datetime, value: float) -> Signal:
    return Signal(
        ts=ts,
        source=SignalSource.PROMETHEUS,
        kind=SignalKind.CPU_THROTTLED,
        severity=Severity.HIGH if value > 0.3 else Severity.INFO,
        target=Target(kind="Pod", namespace="shop", name="api-1", container="app"),
        value=value,
        message=f"CPU throttle ratio: {value:.1%}",
    )


def test_window_analysis_carries_window_coverage_and_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    points = [_cpu(T(13, m), v) for m, v in ((35, 0.05), (40, 0.06), (45, 0.05), (50, 0.07))]
    points += [_cpu(T(14, m), v) for m, v in ((5, 0.5), (10, 0.6), (15, 0.55), (20, 0.58))]
    collected = WindowCollection(
        window=AnalysisWindow(
            start=WINDOW.start, end=WINDOW.end,
            baseline_start=BASELINE.start, baseline_end=BASELINE.end, step_s=15,
        ),
        rca_signals=[points[5]],
        timeline_signals=points,
        baseline_logs="",
        window_logs="",
        coverage=[SourceCoverage(source="prometheus", status="ok", detail="range query, step 15s")],
        errors=[],
        succeeded=["prometheus", "events"],
        degraded=False,
    )
    try:
        with (
            patch("kubernetes.config.load_incluster_config"),
            patch("kubernetes.config.load_kube_config"),
            patch("kubernetes.client.CoreV1Api"),
            patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector", return_value=MagicMock()),
            patch("signalpilot.collectors.registry.CollectorRegistry.register_defaults"),
            patch("signalpilot.analysis.window_collect.collect_for_window", return_value=collected) as collect,
            patch("signalpilot.topology.TopologyBuilder.build"),
        ):
            analysis = AnalysisPipeline().run(
                AnalysisOptions(namespace="shop", window=WINDOW, run_id="run-7", persist=False),
                quiet=True,
            )
    finally:
        get_settings.cache_clear()

    assert collect.call_args.args[2:4] == (WINDOW, BASELINE)
    assert analysis.window == collected.window
    assert analysis.run_id == "run-7"
    assert [c.source for c in analysis.source_coverage] == ["prometheus"]
    assert any(r.metric == "cpu_throttled" and r.is_regression for r in analysis.regressions)
    assert any(f.rule_id == "cpu_throttled" for f in analysis.findings)

"""Minor findings from the 1.1 review: time parsing, strict JSON, previous logs, Rich markup."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from signalpilot.analysis.window import TimeWindow, WindowError, default_baseline, parse_window
from signalpilot.cli import app
from signalpilot.collectors.logs import LogsCollector, WindowLogs
from signalpilot.models import Analysis, Finding, RegressionWindow, Severity, Target
from tests.unit.conftest_k8s import ns

runner = CliRunner()


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


# ── 9: unusable time values are usage errors ───────────────────────────────

BAD_WINDOWS = [
    "999999999999999..now",
    "now-99999999999d..now",
    "\u00b2..now",
    "\u0661\u0667\u0669\u0667..now",
    "now-\u0663\u0660m..now",
    "0001-01-01T00:00:00+05:00..now",
    "now-30m..9999-12-31T23:59:59-05:00",
    "9" * 5000 + "..now",
]


@pytest.mark.parametrize("text", BAD_WINDOWS, ids=range(len(BAD_WINDOWS)))
def test_unusable_time_raises_window_error(text: str) -> None:
    with pytest.raises(WindowError):
        parse_window(text, T(15))


def test_baseline_before_year_one_raises_window_error() -> None:
    window = parse_window("0001-01-01T00:00:00Z..0001-01-01T01:00:00Z", T(15))
    with pytest.raises(WindowError, match="default baseline"):
        default_baseline(window)


@pytest.mark.parametrize(
    "text",
    ["999999999999999..now", "now-99999999999d..now", "0001-01-01T00:00:00Z..0001-01-01T01:00:00Z"],
)
def test_cli_exits_2_for_unusable_time(text: str) -> None:
    result = runner.invoke(app, ["analyze", "shop", "--window", text])
    assert result.exit_code == 2, result.exception
    assert "--window" in _plain(result.output)


# ── 10: strict JSON ────────────────────────────────────────────────────────


def _analysis(**update: Any) -> Analysis:
    return Analysis(id="a1", ts=T(14), namespace="shop", deploy_change=None, **update)


@pytest.mark.parametrize("command", ["analyze", "gate"])
@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_non_finite_number_fails_and_names_the_path(command: str, value: float) -> None:
    bad = RegressionWindow(
        metric="cpu_usage", before_mean=1.0, after_mean=2.0, pct_change=value, z_score=1.0,
        is_regression=False,
    )
    with patch("signalpilot.cli._run_analysis", return_value=_analysis(regressions=[bad])):
        result = runner.invoke(app, [command, "shop", "--format", "json"])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "$.analysis.regressions[0].pct_change" in result.stderr


# ── 11: previous container logs ────────────────────────────────────────────


def _collect_logs(restart_count: int) -> tuple[WindowLogs, MagicMock]:
    def read(**kwargs: Any) -> str:
        if kwargs.get("previous"):
            return "2026-12-22T14:05:00Z ERROR crash\n    at Pay.charge(Pay.java:42)"
        return "2026-12-22T14:06:00Z INFO restarted"

    collector = LogsCollector(tail_lines=100)
    api = MagicMock()
    api.list_namespaced_pod.return_value = ns({"items": [{
        "metadata": {"name": "api-1"},
        "spec": {"containers": [{"name": "app"}]},
        "status": {"container_statuses": [{"name": "app", "restart_count": restart_count}]},
    }]})
    api.read_namespaced_pod_log.side_effect = read
    collector._api = api
    logs = collector.collect_window(
        "shop", None, MagicMock(label_selector="app=api"),
        TimeWindow(T(13, 30), T(14)), TimeWindow(T(14), T(14, 30)), now=T(15),
    )
    return logs, api


def test_restarted_container_includes_previous_logs_first() -> None:
    logs, api = _collect_logs(restart_count=2)
    assert logs.window_text == "ERROR crash\n    at Pay.charge(Pay.java:42)\nINFO restarted"
    previous = api.read_namespaced_pod_log.call_args_list[-1].kwargs
    assert previous["previous"] is True
    assert previous["timestamps"] is True
    assert previous["since_seconds"] == 5400
    assert len(logs.signals) == 1
    assert logs.signals[0].value == 1.0


def test_container_without_restarts_reads_current_only() -> None:
    logs, api = _collect_logs(restart_count=0)
    assert logs.window_text == "INFO restarted"
    assert api.read_namespaced_pod_log.call_count == 1


# ── 12: exception and finding text is not Rich markup ──────────────────────


def test_error_text_with_markup_is_printed_literally() -> None:
    with patch("signalpilot.cli._run_analysis", side_effect=RuntimeError("bad [/red] [x]")):
        result = runner.invoke(app, ["analyze", "shop"])
    assert result.exit_code == 1, result.exception
    assert "bad [/red] [x]" in _plain(result.output)


def test_finding_titles_with_brackets_are_printed_literally() -> None:
    finding = Finding(
        id="f1", title="[api] boom [/x]", severity=Severity.HIGH, confidence=0.9, blast_radius=0.0,
        target=Target(kind="Pod", namespace="shop", name="api-1"), explanation="why [/y]",
    )
    analysis = _analysis(findings=[finding], narrative="story [/z]")
    with patch("signalpilot.cli._run_analysis", return_value=analysis):
        table = runner.invoke(app, ["analyze", "shop"])
        gate = runner.invoke(app, ["gate", "shop"])
    assert table.exit_code == 0, table.exception
    assert "[api] boom" in _plain(table.output)
    assert "story [/z]" in _plain(table.output)
    assert gate.exit_code == 1
    assert "[api] boom [/x]" in _plain(gate.output)
    assert "why [/y]" in _plain(gate.output)

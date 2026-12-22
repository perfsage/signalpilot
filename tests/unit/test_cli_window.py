"""CLI window flags and JSON output."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Optional
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from signalpilot.cli import app
from signalpilot.models import Analysis, Finding, Severity, Target

runner = CliRunner()
T = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)


def _plain(text: str) -> str:
    """Drop ANSI codes: typer forces colour on GitHub Actions and with FORCE_COLOR."""
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def _analysis(findings: Optional[list[Finding]] = None) -> Analysis:
    return Analysis(id="a1", ts=T, namespace="shop", deploy_change=None, findings=findings or [])


class TestWindowFlags:
    def test_bad_window_is_a_usage_error(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--window", "yesterday..now"])
        assert result.exit_code == 2
        assert "--window" in _plain(result.output)

    @pytest.mark.parametrize(
        ("args", "flag", "raw"),
        [
            (["--window", "now..now-30m"], "--window", "now..now-30m"),
            (
                ["--window", "now-30m..now", "--baseline-window", "now-10m..now"],
                "--baseline-window",
                "now-10m..now",
            ),
        ],
    )
    def test_usage_error_names_flag_and_raw_value(
        self, args: list[str], flag: str, raw: str
    ) -> None:
        result = runner.invoke(app, ["analyze", "shop", *args])
        assert result.exit_code == 2
        assert flag in _plain(result.output)
        assert raw in _plain(result.output)

    def test_baseline_needs_window(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--baseline-window", "now-2h..now-1h"])
        assert result.exit_code == 2

    def test_run_id_needs_window(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--run-id", "run-7"])
        assert result.exit_code == 2

    def test_window_with_all_deployments_is_rejected(self) -> None:
        with patch("signalpilot.analysis.batch.run_all_deployments") as batch:
            result = runner.invoke(app, ["analyze", "shop", "-a", "--window", "now-30m..now"])
        assert result.exit_code == 2
        batch.assert_not_called()

    def test_unknown_format_is_rejected(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--format", "xml"])
        assert result.exit_code == 2


class TestJsonOutput:
    def test_analyze_json_stdout_is_only_the_envelope(self) -> None:
        with patch("signalpilot.cli._run_analysis", return_value=_analysis()) as run:
            result = runner.invoke(app, [
                "analyze", "shop", "-d", "api", "--window", "now-30m..now",
                "--run-id", "run-7", "--format", "json",
            ])
        assert result.exit_code == 0, result.output
        body = json.loads(result.stdout)
        assert body["schema"] == "perfsage.signalpilot.analysis/1.0"
        assert body["analysis"]["namespace"] == "shop"
        options = run.call_args.args[0]
        assert options.window.duration_s == 1800
        assert options.baseline.end == options.window.start
        assert options.run_id == "run-7"
        assert run.call_args.args[2] is True

    def test_analyze_json_error_goes_to_stderr(self) -> None:
        with patch("signalpilot.cli._run_analysis", side_effect=RuntimeError("window needs Prometheus")):
            result = runner.invoke(app, ["analyze", "shop", "--window", "now-3h..now-2h", "--format", "json"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "needs Prometheus" in result.stderr

    def test_gate_json_fails_on_high_finding(self) -> None:
        finding = Finding(
            id="f1", title="CPU throttling", severity=Severity.HIGH, confidence=0.9,
            blast_radius=0.0, target=Target(kind="Pod", namespace="shop", name="api-1"),
            explanation="x",
        )
        with patch("signalpilot.cli._run_analysis", return_value=_analysis([finding])):
            result = runner.invoke(app, ["gate", "shop", "--window", "now-30m..now", "--format", "json"])
        assert result.exit_code == 1
        assert json.loads(result.stdout)["analysis"]["findings"][0]["severity"] == "high"
        assert "Gate FAILED" in result.stderr

    def test_gate_json_usage_error_keeps_stdout_empty(self) -> None:
        result = runner.invoke(app, ["gate", "shop", "--threshold", "bogus", "--format", "json"])
        assert result.exit_code == 2
        assert result.stdout == ""
        assert "Invalid threshold 'bogus'" in result.stderr

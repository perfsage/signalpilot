"""``analyze --record`` and ``signalpilot replay``."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.recording import Recording, write_recording
from signalpilot.cli import app
from signalpilot.config import get_settings
from signalpilot.models import Analysis, Severity, Signal, SignalKind, SignalSource, Target

runner = CliRunner()
T0 = datetime(2026, 12, 22, 14, tzinfo=timezone.utc)


def _collapsed(output: str) -> str:
    """Ignore ANSI colour and Rich wrapping. Typer forces colour on GitHub Actions."""
    return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", output).split())


@pytest.fixture(autouse=True)
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    yield tmp_path / "data"
    get_settings.cache_clear()


def _recording() -> Recording:
    return Recording(
        signalpilot_version="1.2.0", recorded_at=T0, namespace="shop", deployment="api",
        rca_signals=[Signal(
            ts=T0, source=SignalSource.KUBE_API, kind=SignalKind.OOM_KILLED, severity=Severity.CRITICAL,
            target=Target(kind="Pod", namespace="shop", name="api-7d9f8b6c4d-x2x9z", container="app"),
            message="Container app last terminated due to OOMKilled",
        )],
        sources_used=["kube_api"], sources_succeeded=["kube_api"],
    )


class TestRecordOption:
    def test_record_path_reaches_the_pipeline(self, tmp_path: Path) -> None:
        seen: list[AnalysisOptions] = []

        def fake_run(self, options, output=None, quiet=False, on_progress=None) -> Analysis:
            seen.append(options)
            return Analysis(id="a1", ts=T0, namespace="shop", deploy_change=None)

        with patch("signalpilot.analysis.pipeline.AnalysisPipeline.run", fake_run):
            result = runner.invoke(app, ["analyze", "shop", "-q", "--record", str(tmp_path / "r.json.gz")])
        assert result.exit_code == 0, result.output
        assert seen[0].record_to == tmp_path / "r.json.gz"

    def test_bad_suffix_is_refused_before_collecting(self, tmp_path: Path) -> None:
        with patch("signalpilot.analysis.pipeline.AnalysisPipeline.run", side_effect=AssertionError("ran")):
            result = runner.invoke(app, ["analyze", "shop", "--record", str(tmp_path / "r.txt")])
        assert result.exit_code == 2
        assert ".json or .json.gz" in _collapsed(result.output)

    def test_all_deployments_cannot_be_recorded(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["analyze", "shop", "-a", "--record", str(tmp_path / "r.json")])
        assert result.exit_code == 2
        assert "--all-deployments" in _collapsed(result.output)


class TestReplayCommand:
    def test_replay_prints_the_analysis(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json"
        write_recording(_recording(), path)
        result = runner.invoke(app, ["replay", str(path)])
        assert result.exit_code == 0, result.output
        assert "OOM" in result.output
        assert "replayed, not saved" in _collapsed(result.output)

    def test_replay_json_envelope_and_html(self, tmp_path: Path) -> None:
        path = tmp_path / "r.json.gz"
        write_recording(_recording(), path)
        html = tmp_path / "report.html"
        result = runner.invoke(app, ["replay", str(path), "--format", "json", "-o", str(html)])
        assert result.exit_code == 0, result.output
        envelope = json.loads(result.stdout)
        assert envelope["schema"] == "perfsage.signalpilot.analysis/1.0"
        assert any(f["rule_id"] == "oom_killed" for f in envelope["analysis"]["findings"])
        assert html.read_text().startswith("<!DOCTYPE html>")

    def test_unreadable_recording_is_explained(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["replay", str(tmp_path / "missing.json")])
        assert result.exit_code == 1
        assert "cannot be read" in _collapsed(result.output)

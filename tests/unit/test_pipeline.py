"""Unit tests for AnalysisPipeline."""

from __future__ import annotations

import inspect
from unittest.mock import MagicMock, patch

import pytest

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline, ProgressEvent


class TestAnalysisPipelineContract:
    def test_run_accepts_analysis_options(self) -> None:
        sig = inspect.signature(AnalysisPipeline.run)
        params = list(sig.parameters)
        assert params[1] == "options"
        assert "AnalysisOptions" in str(sig.parameters["options"].annotation)

    def test_progress_callback_receives_phases(self) -> None:
        events: list[ProgressEvent] = []

        def on_progress(ev: ProgressEvent) -> None:
            events.append(ev)

        mock_analysis = MagicMock()
        mock_analysis.id = "abc123"
        mock_analysis.degraded = False
        mock_analysis.findings = []

        def fake_execute(options, output, quiet, on_progress_cb):
            for phase, step_id, pct in (
                ("observe", "collect", 25),
                ("correlate", "logs", 50),
                ("explain", "rca", 75),
                ("deliver", "save", 95),
            ):
                if on_progress_cb:
                    on_progress_cb(
                        ProgressEvent(
                            phase=phase,
                            step_id=step_id,
                            pct=pct,
                            label=f"{phase}…",
                        )
                    )
            return mock_analysis

        with patch.object(AnalysisPipeline, "_execute", side_effect=fake_execute):
            AnalysisPipeline().run(
                AnalysisOptions(namespace="ns", deployment="api", persist=False),
                on_progress=on_progress,
            )

        phases = {e.phase for e in events}
        assert "observe" in phases
        assert "correlate" in phases
        assert "explain" in phases
        assert "deliver" in phases

    def test_run_analysis_delegates_to_pipeline(self) -> None:
        from signalpilot.cli import _run_analysis

        mock_analysis = MagicMock()
        with patch("signalpilot.analysis.pipeline.AnalysisPipeline.run", return_value=mock_analysis) as run:
            result = _run_analysis(
                AnalysisOptions(namespace="ns", deployment="dep", persist=False),
                quiet=True,
            )
        assert result is mock_analysis
        run.assert_called_once()
        assert run.call_args[0][0].namespace == "ns"


class TestE2EHelperContract:
    def test_analyze_helper_uses_analysis_options(self) -> None:
        """E2E _analyze must not use legacy positional _run_analysis args."""
        import tests.e2e.test_e2e_scenarios as e2e_mod

        source = inspect.getsource(e2e_mod.TestE2EScenarios._analyze)
        assert "AnalysisOptions" in source
        assert "persist=False" in source or "persist = False" in source
        assert "_run_analysis(" not in source or "AnalysisOptions" in source

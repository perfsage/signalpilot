"""Window fields on the Analysis model."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from signalpilot.models import Analysis, AnalysisWindow, SourceCoverage

T = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)


def test_analysis_defaults_have_no_window() -> None:
    a = Analysis(id="a1", ts=T, namespace="shop", deploy_change=None)
    assert a.window is None
    assert a.run_id is None
    assert a.source_coverage == []


def test_window_fields_round_trip_through_json() -> None:
    a = Analysis(
        id="a1",
        ts=T,
        namespace="shop",
        deploy_change=None,
        run_id="run-7",
        window=AnalysisWindow(start=T, end=T, baseline_start=T, baseline_end=T, step_s=15),
        source_coverage=[SourceCoverage(source="prometheus", status="ok", detail="range query")],
    )
    again = Analysis.model_validate_json(a.model_dump_json())
    assert again.window == a.window
    assert again.run_id == "run-7"
    assert again.source_coverage[0].status == "ok"


def test_coverage_status_is_restricted() -> None:
    with pytest.raises(ValidationError):
        SourceCoverage(source="prometheus", status="great")


def test_stored_1_0_analysis_still_loads() -> None:
    legacy = '{"id":"a1","ts":"2026-06-17T10:00:00Z","namespace":"shop","deploy_change":null}'
    assert Analysis.model_validate_json(legacy).window is None

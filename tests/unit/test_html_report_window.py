"""HTML report shows the analysis window and source coverage."""

from __future__ import annotations

from datetime import datetime, timezone

from signalpilot.models import Analysis, AnalysisWindow, SourceCoverage
from signalpilot.report.html import generate_html_report

T = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 22, 14, 30, tzinfo=timezone.utc)


def test_window_banner_and_coverage_rendered() -> None:
    analysis = Analysis(
        id="a1", ts=T2, namespace="shop", deploy_change=None, run_id="run-7",
        window=AnalysisWindow(start=T, end=T2, baseline_start=T, baseline_end=T, step_s=15),
        source_coverage=[
            SourceCoverage(source="prometheus", status="ok", detail="range query, step 15s"),
            SourceCoverage(source="kube_api", status="skipped", detail="current-state source"),
        ],
    )
    html = generate_html_report(analysis)
    assert "Analysis Window" in html
    assert "2026-12-22 14:00:00" in html
    assert "run-7" in html
    assert "range query, step 15s" in html
    assert "Kube API" in html


def test_no_banner_without_window() -> None:
    html = generate_html_report(Analysis(id="a1", ts=T, namespace="shop", deploy_change=None))
    assert "Analysis Window" not in html


def test_window_section_escapes_run_id_and_coverage_detail() -> None:
    analysis = Analysis(
        id="a1", ts=T2, namespace="shop", deploy_change=None, run_id="<script>run()</script>",
        window=AnalysisWindow(start=T, end=T2, baseline_start=T, baseline_end=T, step_s=15),
        source_coverage=[SourceCoverage(source="logs", status="failed", detail="<img src=x>")],
    )
    html = generate_html_report(analysis)
    assert "<script>run()</script>" not in html
    assert "&lt;script&gt;run()&lt;/script&gt;" in html
    assert "<img src=x>" not in html

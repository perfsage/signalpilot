from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from signalpilot.analysis.batch import _merge_findings, run_all_deployments
from signalpilot.analysis.options import AnalysisOptions
from signalpilot.models import Analysis, Finding, Fix, Severity, Target


def test_merge_findings_prefixes_deployment():
    f = Finding(
        id="f1",
        title="OOM",
        severity=Severity.HIGH,
        confidence=0.9,
        blast_radius=0.2,
        target=Target(kind="Pod", namespace="ns", name="p1"),
        explanation="oom",
        fixes=[Fix(description="fix", kind="patch")],
    )
    merged = _merge_findings("dep-a", [f])
    assert merged[0].title == "[dep-a] OOM"
    assert merged[0].id == "dep-a:f1"


@patch("signalpilot.analysis.batch.list_deployments", return_value=["a", "b"])
@patch("signalpilot.cli._run_analysis")
def test_run_all_deployments_merges(mock_run, mock_list, tmp_path, monkeypatch):
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    from signalpilot.config import get_settings

    get_settings.cache_clear()

    def fake_run(options, output, quiet):
        return Analysis(
            id=f"id-{options.deployment}",
            ts=datetime.now(timezone.utc),
            namespace=options.namespace,
            deployment=options.deployment,
            deploy_change=None,
            findings=[
                Finding(
                    id="f1",
                    title="Issue",
                    severity=Severity.MEDIUM,
                    confidence=0.8,
                    blast_radius=0.1,
                    target=Target(kind="Pod", namespace="ns", name="p"),
                    explanation="x",
                    fixes=[Fix(description="f", kind="info")],
                )
            ],
            sources_used=["kube_api"],
        )

    mock_run.side_effect = fake_run
    progress: list[dict] = []
    analysis = run_all_deployments(
        AnalysisOptions(namespace="ns"),
        on_progress=progress.append,
    )
    assert analysis.deployment == "all (2 deployments)"
    assert len(analysis.findings) == 2
    assert mock_run.call_count == 2
    assert any(ev.get("step_id") == "done" for ev in progress)


@patch("signalpilot.analysis.batch.list_deployments", return_value=[])
def test_run_all_deployments_empty_raises(mock_list):
    with pytest.raises(ValueError, match="No deployments"):
        run_all_deployments(AnalysisOptions(namespace="ns"))

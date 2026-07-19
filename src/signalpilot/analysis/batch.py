"""Batch RCA across all deployments in a namespace."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.models import Analysis, Finding, Severity
from signalpilot.narrate.template import generate_narrative
from signalpilot.report.html import generate_html_report
from signalpilot.storage.analysis_store import AnalysisStore

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[dict], None]

_SEV_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def list_deployments(namespace: str) -> list[str]:
    """Return sorted deployment names in *namespace*."""
    from kubernetes import client

    from signalpilot.collectors.kube_api import _load_kube_config
    from signalpilot.config import get_settings

    _load_kube_config(get_settings())
    items = client.AppsV1Api().list_namespaced_deployment(namespace).items
    return sorted(d.metadata.name for d in items)


def _emit(cb: Optional[ProgressCallback], payload: dict) -> None:
    if cb:
        cb(payload)


def _merge_findings(deployment: str, findings: list[Finding]) -> list[Finding]:
    merged: list[Finding] = []
    for f in findings:
        title = f.title if f.title.startswith(f"[{deployment}]") else f"[{deployment}] {f.title}"
        merged.append(f.model_copy(update={"title": title, "id": f"{deployment}:{f.id}"}))
    return merged


def run_all_deployments(
    options: AnalysisOptions,
    on_progress: Optional[ProgressCallback] = None,
) -> Analysis:
    """
    Analyze every deployment in *options.namespace* and return a merged Analysis.

    Progress events (when *on_progress* is set):
      {type: 'batch', step_id: 'discover'|'analyze'|'merge'|'render',
       pct: int, label: str, current: int, total: int, deployment: str|None}
    """
    from signalpilot.cli import _run_analysis

    namespace = options.namespace
    deployments = list_deployments(namespace)
    total = len(deployments)

    if total == 0:
        raise ValueError(f"No deployments found in namespace '{namespace}'.")

    _emit(
        on_progress,
        {
            "type": "batch",
            "step_id": "discover",
            "pct": 5,
            "label": f"Found {total} deployment(s) in {namespace}",
            "current": 0,
            "total": total,
            "deployment": None,
        },
    )

    batch_id = uuid.uuid4().hex[:12]
    all_findings: list[Finding] = []
    all_errors: list[str] = []
    sources_used: set[str] = set()
    sources_succeeded: set[str] = set()
    degraded = False
    child_ids: list[str] = []
    start = datetime.now(timezone.utc)

    per_dep_pct = 85 // max(total, 1)

    for idx, dep in enumerate(deployments, start=1):
        base_pct = 10 + (idx - 1) * per_dep_pct
        _emit(
            on_progress,
            {
                "type": "batch",
                "step_id": "analyze",
                "pct": base_pct,
                "label": f"Analyzing {dep} ({idx}/{total}) — collecting signals…",
                "current": idx,
                "total": total,
                "deployment": dep,
            },
        )

        dep_options = AnalysisOptions(
            namespace=namespace,
            deployment=dep,
            git_repo=options.git_repo,
            deep_network=options.deep_network,
            persist=False,
            run_ai=False,
        )
        try:
            child = _run_analysis(dep_options, None, True)
            child_ids.append(child.id)
            all_findings.extend(_merge_findings(dep, child.findings))
            all_errors.extend(child.collection_errors)
            sources_used.update(child.sources_used)
            sources_succeeded.update(child.sources_succeeded)
            degraded = degraded or child.degraded
        except Exception as exc:
            msg = f"{dep}: {exc}"
            all_errors.append(msg)
            logger.warning("Batch analysis failed for %s: %s", dep, exc)
            degraded = True

        _emit(
            on_progress,
            {
                "type": "batch",
                "step_id": "analyze",
                "pct": base_pct + per_dep_pct // 2,
                "label": f"Completed {dep} ({idx}/{total}) — {len(all_findings)} finding(s) so far",
                "current": idx,
                "total": total,
                "deployment": dep,
            },
        )

    all_findings.sort(key=lambda f: (_SEV_RANK.get(f.severity, 9), -f.confidence))

    _emit(
        on_progress,
        {
            "type": "batch",
            "step_id": "merge",
            "pct": 92,
            "label": f"Merging results from {total} deployment(s)…",
            "current": total,
            "total": total,
            "deployment": None,
        },
    )

    duration_s = (datetime.now(timezone.utc) - start).total_seconds()
    dep_label = f"all ({total} deployments)"
    analysis = Analysis(
        id=batch_id,
        ts=start,
        namespace=namespace,
        deployment=dep_label,
        deploy_change=None,
        findings=all_findings,
        narrative="",
        sources_used=sorted(sources_used),
        sources_succeeded=sorted(sources_succeeded),
        collection_errors=all_errors,
        degraded=degraded,
        duration_s=duration_s,
    )
    analysis = analysis.model_copy(update={"narrative": generate_narrative(analysis)})

    if options.run_ai:
        from signalpilot.narrate.llm import polish_narrative

        analysis = analysis.model_copy(
            update={"narrative": polish_narrative(analysis), "ai_polished": True}
        )

    _emit(
        on_progress,
        {
            "type": "batch",
            "step_id": "render",
            "pct": 96,
            "label": "Rendering combined report…",
            "current": total,
            "total": total,
            "deployment": None,
        },
    )

    html = generate_html_report(analysis)
    if options.persist:
        AnalysisStore().save(analysis, html)

    _emit(
        on_progress,
        {
            "type": "batch",
            "step_id": "done",
            "pct": 100,
            "label": f"Complete — {len(all_findings)} finding(s) across {total} deployment(s)",
            "current": total,
            "total": total,
            "deployment": None,
            "child_ids": child_ids,
        },
    )

    return analysis

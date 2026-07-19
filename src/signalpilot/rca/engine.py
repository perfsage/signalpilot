"""
RCA engine for PerfSage SignalPilot.

Orchestrates:
1. Apply all RCA rules to collected evidence
2. Score and rank findings
3. Return Analysis with ranked findings
"""
from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

from signalpilot.models import (
    Analysis,
    DeployChange,
    LogCluster,
    RegressionWindow,
    Signal,
)
from signalpilot.rca.rules import ALL_RULES, RcaContext
from signalpilot.rca.scoring import rank_findings
from signalpilot.topology import TopologyBuilder


class RcaEngine:
    """
    Main RCA orchestrator.

    Usage:
        engine = RcaEngine()
        analysis = engine.analyze(
            namespace="my-ns",
            signals=signals,
            log_clusters=clusters,
            regressions=regressions,
            deploy_change=deploy,
            topology=topo_builder,
        )
    """

    def __init__(self) -> None:
        self._rules = list(ALL_RULES)

    def analyze(
        self,
        namespace: str,
        signals: list[Signal],
        log_clusters: Optional[list[LogCluster]] = None,
        regressions: Optional[list[RegressionWindow]] = None,
        deploy_change: Optional[DeployChange] = None,
        topology: Optional[TopologyBuilder] = None,
        deployment: Optional[str] = None,
        sources_used: Optional[list[str]] = None,
        sources_succeeded: Optional[list[str]] = None,
        collection_errors: Optional[list[str]] = None,
        degraded: bool = False,
        analysis_id: Optional[str] = None,
    ) -> Analysis:
        """Run all RCA rules and return a ranked Analysis."""
        start = time.monotonic()
        log_clusters = log_clusters or []
        regressions = regressions or []
        sources_used = sources_used or []
        sources_succeeded = sources_succeeded or []
        collection_errors = collection_errors or []

        ctx = RcaContext(
            signals=signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=deploy_change,
            namespace=namespace,
            deployment=deployment,
        )

        all_findings = []
        for rule_fn in self._rules:
            try:
                found = rule_fn(ctx)
                all_findings.extend(found)
            except Exception as exc:
                logger.warning("RCA rule %s raised unexpectedly: %s", rule_fn.__name__, exc, exc_info=True)

        ranked = rank_findings(all_findings, topo=topology)

        elapsed = time.monotonic() - start
        rev = deploy_change.to_revision if deploy_change else None

        return Analysis(
            id=analysis_id or uuid.uuid4().hex[:12],
            ts=datetime.now(timezone.utc),
            namespace=namespace,
            deployment=deployment,
            revision=rev,
            deploy_change=deploy_change,
            regressions=regressions,
            log_clusters=log_clusters,
            topology=topology.graph() if topology else None,
            findings=ranked,
            narrative="",
            sources_used=sources_used,
            sources_succeeded=sources_succeeded,
            collection_errors=collection_errors,
            degraded=degraded,
            duration_s=elapsed,
        )

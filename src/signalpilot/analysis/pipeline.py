"""Core analysis pipeline — observe → correlate → explain → deliver."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.config import get_settings
from signalpilot.models import Analysis

logger = logging.getLogger(__name__)

ProgressCallback = Callable[["ProgressEvent"], None]


@dataclass(frozen=True)
class ProgressEvent:
    phase: str
    step_id: str
    pct: int
    label: str
    current: Optional[int] = None
    total: Optional[int] = None
    collector: Optional[str] = None


class AnalysisPipeline:
    """Runs the full RCA pipeline with optional progress callbacks."""

    def run(
        self,
        options: AnalysisOptions,
        output: Optional[Path] = None,
        quiet: bool = False,
        on_progress: Optional[ProgressCallback] = None,
    ) -> Analysis:
        return self._execute(options, output, quiet, on_progress)

    def _emit(
        self,
        on_progress: Optional[ProgressCallback],
        *,
        phase: str,
        step_id: str,
        pct: int,
        label: str,
        current: Optional[int] = None,
        total: Optional[int] = None,
        collector: Optional[str] = None,
    ) -> None:
        if on_progress:
            on_progress(
                ProgressEvent(
                    phase=phase,
                    step_id=step_id,
                    pct=pct,
                    label=label,
                    current=current,
                    total=total,
                    collector=collector,
                )
            )

    def _execute(
        self,
        options: AnalysisOptions,
        output: Optional[Path],
        quiet: bool,
        on_progress: Optional[ProgressCallback],
    ) -> Analysis:
        from signalpilot.analysis.logs import cluster_logs
        from signalpilot.collectors.deploy import get_deploy_change
        from signalpilot.collectors.logs import LogsCollector
        from signalpilot.collectors.registry import CollectorRegistry, InsufficientDataError
        from signalpilot.detect.regression import detect_regressions
        from signalpilot.kubernetes.pod_selector import resolve_pod_selector
        from signalpilot.narrate.template import generate_narrative
        from signalpilot.rca.engine import RcaEngine
        from signalpilot.report.html import generate_html_report
        from signalpilot.storage.analysis_store import AnalysisStore
        from signalpilot.timeline import SignalTimeline
        from signalpilot.topology import TopologyBuilder

        settings = get_settings()
        namespace = options.namespace
        deployment = options.deployment
        collection_errors: list[str] = []

        if not quiet:
            from rich.console import Console

            Console().print(
                f"[bold blue]⚡ SignalPilot[/bold blue] analyzing namespace "
                f"[yellow]{namespace}[/yellow]..."
            )

        self._emit(
            on_progress,
            phase="observe",
            step_id="validate",
            pct=5,
            label="Loading cluster configuration…",
        )

        try:
            from kubernetes import config as kube_config

            if settings.kubeconfig:
                kube_config.load_kube_config(
                    config_file=settings.kubeconfig,
                    context=settings.kube_context,
                )
            else:
                try:
                    kube_config.load_incluster_config()
                except Exception:
                    kube_config.load_kube_config(context=settings.kube_context)
        except Exception as e:
            msg = f"Error loading kubeconfig: {e}"
            if not quiet:
                from rich.console import Console

                Console().print(f"[red]{msg}[/red]")
            raise RuntimeError(msg) from e

        try:
            from kubernetes import client as _kc
            from kubernetes.client.exceptions import ApiException

            try:
                _kc.CoreV1Api().read_namespace(namespace)
            except ApiException as exc:
                if exc.status == 404:
                    msg = f"Namespace '{namespace}' does not exist in the cluster."
                    if not quiet:
                        from rich.console import Console

                        Console().print(f"[red]{msg}[/red]")
                    raise ValueError(msg) from exc
                collection_errors.append(f"namespace check: {exc.reason}")
                if not quiet:
                    from rich.console import Console

                    Console().print(
                        f"[yellow]Warning: could not verify namespace '{namespace}': {exc.reason}[/yellow]"
                    )
        except (ValueError, RuntimeError):
            raise
        except Exception:
            pass

        pod_selector = resolve_pod_selector(namespace, deployment, settings=settings)

        analysis_id = uuid.uuid4().hex[:12]
        timeline = SignalTimeline(run_id=analysis_id)

        def collector_progress(name: str, done: int, total: int) -> None:
            base = 10
            span = 35
            pct = base + int(span * done / max(total, 1))
            self._emit(
                on_progress,
                phase="observe",
                step_id="collect",
                pct=pct,
                label=f"Collecting {name} ({done}/{total})…",
                current=done,
                total=total,
                collector=name,
            )

        registry = CollectorRegistry(settings)
        registry.register_defaults(include_logs=False)
        self._emit(
            on_progress,
            phase="observe",
            step_id="collect",
            pct=10,
            label="Collecting Kubernetes signals…",
        )
        try:
            collection = registry.collect_all(
                namespace,
                deployment,
                pod_selector=pod_selector,
                on_collector_done=collector_progress,
            )
        except InsufficientDataError as exc:
            if not quiet:
                from rich.console import Console

                Console().print(f"[red]{exc}[/red]")
            raise

        signals = list(collection.signals)
        collection_errors.extend(collection.errors)
        degraded = bool(collection.errors)

        self._emit(
            on_progress,
            phase="correlate",
            step_id="logs",
            pct=50,
            label="Analysing container logs…",
        )

        log_collector = LogsCollector(settings, tail_lines=settings.log_tail_lines)
        before_logs = ""
        after_logs = ""
        try:
            _raw_logs, log_signals = log_collector.collect_combined(
                namespace, deployment, pod_selector=pod_selector
            )
            before_logs = _raw_logs.get("previous", "")
            after_logs = _raw_logs.get("current", "")
            signals.extend(log_signals)
        except Exception as exc:
            collection_errors.append(f"logs: {exc}")
            logger.warning("Log collection failed for %s: %s", namespace, exc)

        log_clusters = (
            cluster_logs(before_logs, after_logs, max_clusters=settings.log_max_clusters)
            if (before_logs or after_logs)
            else []
        )

        deploy_change = None
        git_repo = options.git_repo or settings.resolve_git_repo(namespace, deployment)
        if deployment:
            try:
                deploy_change = get_deploy_change(namespace, deployment, settings)
                if deploy_change and git_repo:
                    from signalpilot.collectors.git import enrich_deploy_change

                    deploy_change = enrich_deploy_change(
                        deploy_change,
                        git_repo,
                        pod_annotations=deploy_change.pod_annotations,
                        pod_labels=deploy_change.pod_labels,
                    )
            except Exception as exc:
                collection_errors.append(f"deploy diff: {exc}")
                logger.warning("Deploy change detection failed: %s", exc)

        self._emit(
            on_progress,
            phase="correlate",
            step_id="regress",
            pct=62,
            label="Detecting regressions…",
        )

        topo = TopologyBuilder(settings)
        try:
            topo.build(namespace)
        except Exception as exc:
            collection_errors.append(f"topology: {exc}")
            logger.warning("Topology build failed: %s", exc)

        timeline.add(signals)
        if deploy_change:
            before_sigs, after_sigs = timeline.window(
                deploy_change.deploy_time,
                baseline_s=settings.baseline_window_s,
                analysis_s=settings.analysis_window_s,
            )
            regressions = detect_regressions(before_sigs, after_sigs, target_name=deployment)
        else:
            regressions = []

        self._emit(
            on_progress,
            phase="explain",
            step_id="rca",
            pct=75,
            label="Running RCA engine…",
        )

        sources_used = registry.available_collector_names()
        engine = RcaEngine()
        analysis = engine.analyze(
            namespace=namespace,
            signals=signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=deploy_change,
            topology=topo,
            deployment=deployment,
            sources_used=sources_used,
            sources_succeeded=collection.succeeded,
            collection_errors=collection_errors,
            degraded=degraded,
            analysis_id=analysis_id,
        )

        narrative = generate_narrative(analysis)
        analysis = analysis.model_copy(update={"narrative": narrative})

        if options.run_ai:
            from signalpilot.narrate.llm import polish_narrative

            analysis = analysis.model_copy(
                update={
                    "narrative": polish_narrative(analysis),
                    "ai_polished": True,
                }
            )

        self._emit(
            on_progress,
            phase="deliver",
            step_id="render",
            pct=90,
            label="Rendering report…",
        )

        html = generate_html_report(analysis)
        timeline_path = timeline.persist()

        self._emit(
            on_progress,
            phase="deliver",
            step_id="save",
            pct=95,
            label="Saving report…",
        )

        if options.persist:
            AnalysisStore().save(analysis, html, timeline_path)

        if output:
            output.write_text(html, encoding="utf-8")
            if not quiet:
                from rich.console import Console

                Console().print(f"[green]Report written to {output}[/green]")

        if degraded and not quiet:
            from rich.console import Console

            Console().print(
                "[yellow]Analysis completed in degraded mode — some collectors failed.[/yellow]"
            )

        self._emit(
            on_progress,
            phase="deliver",
            step_id="complete",
            pct=100,
            label="Analysis complete",
        )

        return analysis

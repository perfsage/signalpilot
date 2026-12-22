"""Core analysis pipeline — observe → correlate → explain → deliver."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Optional

from rich.markup import escape

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.config import get_settings
from signalpilot.models import Analysis

if TYPE_CHECKING:
    from signalpilot.analysis.recording import Recording
    from signalpilot.config import Settings
    from signalpilot.kubernetes.pod_selector import PodSelector
    from signalpilot.models import (
        AnalysisWindow,
        DeployChange,
        LogCluster,
        RegressionWindow,
        Signal,
        SourceCoverage,
    )
    from signalpilot.timeline import SignalTimeline
    from signalpilot.topology import TopologyBuilder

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
        analysis_id = options.analysis_id or uuid.uuid4().hex[:12]
        recording = self.collect(options, quiet, on_progress)
        if options.record_to is not None:
            from signalpilot.analysis.recording import write_recording

            write_recording(recording, options.record_to)
            if not quiet:
                from rich.console import Console

                Console().print(
                    f"[green]Recording written to {escape(str(options.record_to))}[/green]"
                )

        return self._analyse(options, recording, output, quiet, on_progress, analysis_id=analysis_id)

    def collect(
        self,
        options: AnalysisOptions,
        quiet: bool = True,
        on_progress: Optional[ProgressCallback] = None,
    ) -> Recording:
        """Read the cluster for *options* without analysing; ``replay`` analyses the result."""
        from signalpilot.kubernetes.pod_selector import resolve_pod_selector

        settings = get_settings()
        namespace = options.namespace
        deployment = options.deployment
        collection_errors: list[str] = []

        if not quiet:
            from rich.console import Console

            Console().print(
                f"[bold blue]⚡ SignalPilot[/bold blue] analyzing namespace "
                f"[yellow]{escape(namespace)}[/yellow]..."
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

                Console().print(f"[red]{escape(msg)}[/red]")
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

                        Console().print(f"[red]{escape(msg)}[/red]")
                    raise ValueError(msg) from exc
                collection_errors.append(f"namespace check: {exc.reason}")
                if not quiet:
                    from rich.console import Console

                    Console().print(
                        f"[yellow]Warning: could not verify namespace '{escape(namespace)}': {escape(str(exc.reason))}[/yellow]"
                    )
        except (ValueError, RuntimeError):
            raise
        except Exception:
            pass

        pod_selector = resolve_pod_selector(namespace, deployment, settings=settings)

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

        if options.window is not None:
            return self._collect_window(
                options,
                on_progress,
                settings=settings,
                pod_selector=pod_selector,
                collector_progress=collector_progress,
                collection_errors=collection_errors,
            )
        return self._collect_deploy(
            options,
            quiet,
            on_progress,
            settings=settings,
            pod_selector=pod_selector,
            collector_progress=collector_progress,
            collection_errors=collection_errors,
        )

    def replay(
        self,
        recording: Recording,
        output: Optional[Path] = None,
        quiet: bool = True,
        on_progress: Optional[ProgressCallback] = None,
    ) -> Analysis:
        """Analyse recorded collector output again, without a cluster. Nothing is saved."""
        from signalpilot.analysis.window import TimeWindow

        window = baseline = None
        if recording.window is not None:
            window = TimeWindow(recording.window.start, recording.window.end)
            baseline = TimeWindow(recording.window.baseline_start, recording.window.baseline_end)
        options = AnalysisOptions(
            namespace=recording.namespace,
            deployment=recording.deployment,
            persist=False,
            window=window,
            baseline=baseline,
            run_id=recording.run_id,
        )
        return self._analyse(
            options, recording, output, quiet, on_progress, analysis_id=uuid.uuid4().hex[:12]
        )

    def _collect_deploy(
        self,
        options: AnalysisOptions,
        quiet: bool,
        on_progress: Optional[ProgressCallback],
        *,
        settings: Settings,
        pod_selector: PodSelector,
        collector_progress: Callable[[str, int, int], None],
        collection_errors: list[str],
    ) -> Recording:
        """Collect the current state and the latest rollout."""
        from signalpilot import __version__
        from signalpilot.analysis.recording import Recording
        from signalpilot.collectors.deploy import get_deploy_change
        from signalpilot.collectors.logs import LogsCollector
        from signalpilot.collectors.registry import CollectorRegistry, InsufficientDataError
        from signalpilot.models import SourceCoverage
        from signalpilot.topology import TopologyBuilder

        namespace = options.namespace
        deployment = options.deployment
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

                Console().print(f"[red]{escape(str(exc))}[/red]")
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

        topo = TopologyBuilder(settings)
        try:
            topo.build(namespace)
        except Exception as exc:
            collection_errors.append(f"topology: {exc}")
            logger.warning("Topology build failed: %s", exc)

        return Recording(
            signalpilot_version=__version__,
            recorded_at=datetime.now(timezone.utc),
            namespace=namespace,
            deployment=deployment,
            run_id=options.run_id,
            rca_signals=signals,
            baseline_logs=before_logs,
            window_logs=after_logs,
            deploy_change=deploy_change,
            topology=topo.graph(),
            sources_used=registry.available_collector_names(),
            sources_succeeded=list(collection.succeeded),
            collection_errors=list(collection_errors),
            degraded=degraded,
            coverage=[
                SourceCoverage(source=name, status="partial", detail="; ".join(notes))
                for name, notes in collection.notes.items()
            ],
        )

    def _collect_window(
        self,
        options: AnalysisOptions,
        on_progress: Optional[ProgressCallback],
        *,
        settings: Settings,
        pod_selector: PodSelector,
        collector_progress: Callable[[str, int, int], None],
        collection_errors: list[str],
    ) -> Recording:
        """Collect what every source can say about the window and its baseline."""
        from signalpilot import __version__
        from signalpilot.analysis.recording import Recording
        from signalpilot.analysis.window import default_baseline
        from signalpilot.analysis.window_collect import collect_for_window, merge_samples
        from signalpilot.collectors.deploy import get_deploy_change
        from signalpilot.collectors.logs import LogsCollector
        from signalpilot.collectors.registry import CollectorRegistry
        from signalpilot.models import SourceCoverage
        from signalpilot.topology import TopologyBuilder

        assert options.window is not None
        window = options.window
        baseline = options.baseline or default_baseline(window)
        namespace = options.namespace
        deployment = options.deployment

        registry = CollectorRegistry(settings)
        registry.register_defaults(include_logs=False)
        self._emit(
            on_progress,
            phase="observe",
            step_id="collect",
            pct=10,
            label="Collecting signals for the window…",
        )
        collected = collect_for_window(
            namespace,
            deployment,
            window,
            baseline,
            settings=settings,
            pod_selector=pod_selector,
            registry=registry,
            logs=LogsCollector(settings, tail_lines=settings.log_tail_lines),
            now=datetime.now(timezone.utc),
            on_collector_done=collector_progress,
            sampled=options.samples is not None and options.samples.covers(window),
        )
        if options.samples is not None:
            collected = merge_samples(collected, options.samples, window, namespace)
        collection_errors.extend(collected.errors)
        coverage = list(collected.coverage)

        self._emit(
            on_progress,
            phase="correlate",
            step_id="logs",
            pct=50,
            label="Looking for the rollout in the window…",
        )
        deploy_change = None
        if deployment:
            try:
                candidate = get_deploy_change(namespace, deployment, settings)
                deploy_time = None
                if candidate is not None:
                    deploy_time = candidate.deploy_time
                    if deploy_time.tzinfo is None:
                        deploy_time = deploy_time.replace(tzinfo=timezone.utc)
                if candidate is not None and deploy_time is not None and (
                    baseline.start <= deploy_time <= window.end
                ):
                    git_repo = options.git_repo or settings.resolve_git_repo(namespace, deployment)
                    if git_repo:
                        from signalpilot.collectors.git import enrich_deploy_change

                        candidate = enrich_deploy_change(
                            candidate,
                            git_repo,
                            pod_annotations=candidate.pod_annotations,
                            pod_labels=candidate.pod_labels,
                        )
                    deploy_change = candidate
                    coverage.append(SourceCoverage(
                        source="deploy", status="ok", detail=f"rollout at {deploy_time.isoformat()}"
                    ))
                else:
                    coverage.append(SourceCoverage(
                        source="deploy", status="skipped", detail="no rollout inside the window"
                    ))
            except Exception as exc:
                collection_errors.append(f"deploy diff: {exc}")
                coverage.append(SourceCoverage(source="deploy", status="failed", detail=str(exc)))
                logger.warning("Deploy change detection failed: %s", exc)

        topo = TopologyBuilder(settings)
        try:
            topo.build(namespace)
        except Exception as exc:
            collection_errors.append(f"topology: {exc}")
            logger.warning("Topology build failed: %s", exc)

        return Recording(
            signalpilot_version=__version__,
            recorded_at=datetime.now(timezone.utc),
            namespace=namespace,
            deployment=deployment,
            run_id=options.run_id,
            window=collected.window,
            rca_signals=collected.rca_signals,
            timeline_signals=collected.timeline_signals,
            baseline_logs=collected.baseline_logs,
            window_logs=collected.window_logs,
            incomplete_window_logs=collected.incomplete_window_logs,
            baseline_reliable=collected.baseline_reliable,
            deploy_change=deploy_change,
            topology=topo.graph(),
            sources_used=[c.source for c in coverage if c.status != "skipped"],
            sources_succeeded=list(collected.succeeded),
            collection_errors=list(collection_errors),
            degraded=collected.degraded,
            coverage=coverage,
        )

    def _analyse(
        self,
        options: AnalysisOptions,
        recording: Recording,
        output: Optional[Path],
        quiet: bool,
        on_progress: Optional[ProgressCallback],
        *,
        analysis_id: str,
    ) -> Analysis:
        """Everything after collection: logs, regressions, RCA, narrative, report."""
        from signalpilot.analysis.logs import cluster_logs
        from signalpilot.detect.regression import detect_regressions
        from signalpilot.timeline import SignalTimeline
        from signalpilot.topology import TopologyBuilder

        settings = get_settings()
        self._emit(
            on_progress,
            phase="correlate",
            step_id="logs",
            pct=55,
            label="Clustering logs…",
        )
        log_clusters = (
            cluster_logs(
                recording.baseline_logs,
                recording.window_logs,
                max_clusters=settings.log_max_clusters,
                incomplete_after_logs=recording.incomplete_window_logs,
            )
            if (recording.baseline_logs or recording.window_logs)
            else []
        )
        if not recording.baseline_reliable:
            # Without a complete baseline nothing can be said to be new.
            log_clusters = [c.model_copy(update={"is_new": False}) for c in log_clusters]

        self._emit(
            on_progress,
            phase="correlate",
            step_id="regress",
            pct=62,
            label="Detecting regressions…",
        )
        timeline = SignalTimeline(run_id=analysis_id)
        timeline.add(recording.timeline())
        window = recording.window
        regressions: list[RegressionWindow] = []
        if window is not None:
            before = timeline.signals(
                since=window.baseline_start, until=window.baseline_end - timedelta(microseconds=1)
            )
            after = timeline.signals(since=window.start, until=window.end)
            regressions = detect_regressions(before, after)
        elif recording.deploy_change is not None:
            before_sigs, after_sigs = timeline.window(
                recording.deploy_change.deploy_time,
                baseline_s=settings.baseline_window_s,
                analysis_s=settings.analysis_window_s,
            )
            regressions = detect_regressions(
                before_sigs, after_sigs, target_name=recording.deployment
            )

        return self._finish(
            options,
            output,
            quiet,
            on_progress,
            analysis_id=analysis_id,
            timeline=timeline,
            signals=recording.rca_signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=recording.deploy_change,
            topology=TopologyBuilder(settings).from_graph(recording.topology),
            sources_used=recording.sources_used,
            sources_succeeded=recording.sources_succeeded,
            collection_errors=recording.collection_errors,
            degraded=recording.degraded,
            window=window,
            coverage=recording.coverage,
        )

    def _finish(
        self,
        options: AnalysisOptions,
        output: Optional[Path],
        quiet: bool,
        on_progress: Optional[ProgressCallback],
        *,
        analysis_id: str,
        timeline: SignalTimeline,
        signals: list[Signal],
        log_clusters: list[LogCluster],
        regressions: list[RegressionWindow],
        deploy_change: Optional[DeployChange],
        topology: TopologyBuilder,
        sources_used: list[str],
        sources_succeeded: list[str],
        collection_errors: list[str],
        degraded: bool,
        window: Optional[AnalysisWindow] = None,
        coverage: Optional[list[SourceCoverage]] = None,
    ) -> Analysis:
        from signalpilot.narrate.template import generate_narrative
        from signalpilot.rca.engine import RcaEngine
        from signalpilot.report.html import generate_html_report
        from signalpilot.storage.analysis_store import AnalysisStore

        self._emit(
            on_progress,
            phase="explain",
            step_id="rca",
            pct=75,
            label="Running RCA engine…",
        )

        engine = RcaEngine()
        analysis = engine.analyze(
            namespace=options.namespace,
            signals=signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=deploy_change,
            topology=topology,
            deployment=options.deployment,
            sources_used=sources_used,
            sources_succeeded=sources_succeeded,
            collection_errors=collection_errors,
            degraded=degraded,
            analysis_id=analysis_id,
        )
        analysis = analysis.model_copy(
            update={
                "run_id": options.run_id,
                "window": window,
                "source_coverage": coverage or [],
            }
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
        timeline_path = timeline.persist() if options.persist else None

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

                Console().print(f"[green]Report written to {escape(str(output))}[/green]")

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

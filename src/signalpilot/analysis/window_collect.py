"""Collect signals for an arbitrary time window and record what each source could see."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Literal, Optional

from signalpilot.analysis.window import TimeWindow, choose_step, peak_per_series
from signalpilot.collectors.logs import LogsCollector, WindowLogs, _split_timestamped
from signalpilot.collectors.registry import (
    CollectionResult,
    CollectorDoneCallback,
    CollectorRegistry,
    InsufficientDataError,
)
from signalpilot.config import Settings
from signalpilot.kubernetes.pod_selector import PodSelector
from signalpilot.models import AnalysisWindow, Signal, SignalSource, SourceCoverage

if TYPE_CHECKING:
    from signalpilot.analysis.loadtest import SampledEvidence

SNAPSHOT_SOURCES = frozenset({"kube_api", "metrics_server", "cadvisor", "network"})
EVENT_RETENTION = timedelta(hours=1)


@dataclass(frozen=True)
class WindowCollection:
    """Signals, logs and coverage for one window analysis."""

    window: AnalysisWindow
    rca_signals: list[Signal]
    timeline_signals: list[Signal]
    baseline_logs: str
    window_logs: str
    coverage: list[SourceCoverage]
    errors: list[str]
    succeeded: list[str]
    degraded: bool
    baseline_reliable: bool = True
    incomplete_window_logs: str = ""
    # "pod/container" of every container whose logs were read
    log_containers: tuple[str, ...] = ()


def collect_for_window(
    namespace: str,
    deployment: Optional[str],
    window: TimeWindow,
    baseline: TimeWindow,
    *,
    settings: Settings,
    pod_selector: PodSelector,
    registry: CollectorRegistry,
    logs: LogsCollector,
    now: datetime,
    on_collector_done: Optional[CollectorDoneCallback] = None,
    sampled: bool = False,
) -> WindowCollection:
    """Run every source that can describe ``[baseline.start, window.end]``.

    *sampled* means the current-state sources were sampled during the window (load-test
    mode), so an old window does not need Prometheus.
    """
    step_s = choose_step(baseline.start, window.end)
    ended_ago_s = (now - window.end).total_seconds()
    include_snapshot = ended_ago_s <= settings.snapshot_tolerance_s
    registered = registry.registered_names()
    if not include_snapshot and not sampled and "prometheus" not in registered:
        reason = registry.unavailable.get("prometheus")
        raise InsufficientDataError(
            f"Analysing a window that ended {ended_ago_s / 60:.0f} min ago needs Prometheus; "
            f"none reachable (tried: {', '.join(registry.prometheus_tried_urls) or 'none'}). "
            + (f"{reason}. " if reason else "")
            + "Set SIGNALPILOT_PROMETHEUS_URL."
        )
    exclude = frozenset() if include_snapshot else SNAPSHOT_SOURCES
    result = registry.collect_all(
        namespace,
        deployment,
        since_ts=baseline.start.timestamp(),
        until_ts=window.end.timestamp(),
        require_core=False,
        pod_selector=pod_selector,
        on_collector_done=on_collector_done,
        exclude=exclude,
    )
    if not {"prometheus", "events"} & set(result.succeeded):
        raise InsufficientDataError(
            "Window analysis needs Prometheus or Kubernetes events; neither succeeded. "
            f"Errors: {'; '.join(result.errors) or 'none'}"
        )

    prometheus_points = [s for s in result.signals if s.source == SignalSource.PROMETHEUS]
    rca_signals = [
        in_window
        for s in result.signals
        if s.source != SignalSource.PROMETHEUS
        and (in_window := _place_in_window(s, window)) is not None
    ]
    rca_signals.extend(peak_per_series(prometheus_points, window))
    errors = list(result.errors)
    coverage = _registry_coverage(
        registered, exclude, result, settings, step_s, ended_ago_s, baseline, now,
        unavailable=registry.unavailable, tried_urls=registry.prometheus_tried_urls,
    )

    baseline_logs = ""
    window_logs = ""
    baseline_reliable = False
    incomplete_window_logs = ""
    log_containers: tuple[str, ...] = ()
    try:
        collected_logs = logs.collect_window(namespace, deployment, pod_selector, baseline, window, now)
    except Exception as exc:
        errors.append(f"logs: {exc}")
        coverage.append(SourceCoverage(source="logs", status="failed", detail=str(exc)))
    else:
        baseline_logs = collected_logs.baseline_text
        window_logs = collected_logs.window_text
        rca_signals.extend(collected_logs.signals)
        if collected_logs.degraded:
            errors.extend(f"logs: {failure}" for failure in collected_logs.failures)
        baseline_reliable = bool(baseline_logs.strip())
        incomplete_window_logs = collected_logs.incomplete_window_text
        log_containers = collected_logs.containers
        coverage.append(_logs_coverage(collected_logs, settings))

    return WindowCollection(
        window=AnalysisWindow(
            start=window.start,
            end=window.end,
            baseline_start=baseline.start,
            baseline_end=baseline.end,
            step_s=step_s,
        ),
        rca_signals=rca_signals,
        timeline_signals=list(result.signals),
        baseline_logs=baseline_logs,
        window_logs=window_logs,
        coverage=coverage,
        errors=errors,
        succeeded=list(result.succeeded),
        degraded=bool(errors),
        baseline_reliable=baseline_reliable,
        incomplete_window_logs=incomplete_window_logs,
        log_containers=log_containers,
    )


def merge_samples(
    collected: WindowCollection, samples: SampledEvidence, window: TimeWindow, namespace: str
) -> WindowCollection:
    """Add what was sampled during a load test to the window collection.

    The run's peak replaces a lower final reading of the same level (CPU, memory, disk);
    pod states, events and logs that the final collection no longer sees are added.
    Sampled readings are not added to the regression timeline: they have no baseline.
    """
    from signalpilot.analysis.loadtest import PEAK_KINDS, _state_key, event_key

    rca = list(collected.rca_signals)
    peak_index = {
        _state_key(s): i for i, s in enumerate(rca)
        if s.kind in PEAK_KINDS and s.value is not None and s.source.value in SNAPSHOT_SOURCES
    }
    state_keys = {_state_key(s) for s in rca if s.source != SignalSource.EVENTS}
    event_keys = {event_key(s) for s in rca if s.source == SignalSource.EVENTS}
    pods_only_sampled: set[str] = set()
    # Server-clock cutoff of the run when known; window.end is the producer's clock.
    late = samples.cutoff or window.end + timedelta(seconds=samples.interval_s)
    for sampled in samples.signals:
        if sampled.source.value in SNAPSHOT_SOURCES and sampled.ts > late:
            continue  # read after the run ended (an earlier explicit end): not evidence for it
        placed = _place_in_window(sampled, window)
        if placed is None:
            continue
        if placed.source == SignalSource.EVENTS:
            if event_key(placed) not in event_keys:
                event_keys.add(event_key(placed))
                rca.append(placed)
            continue
        key = _state_key(placed)
        if placed.kind in PEAK_KINDS and placed.value is not None:
            index = peak_index.get(key)
            if index is None:
                peak_index[key] = len(rca)
                rca.append(placed)
            elif placed.value > (rca[index].value or 0.0):
                rca[index] = placed
            continue
        if key not in state_keys:
            state_keys.add(key)
            rca.append(placed)
            if placed.target.kind == "Pod":
                pods_only_sampled.add(placed.target.name)

    baseline = TimeWindow(collected.window.baseline_start, collected.window.baseline_end)
    read = set(collected.log_containers)
    extra_logs: list[str] = []
    logs = LogsCollector(None)
    for key, lines in sorted(samples.logs.items()):
        if key in read:
            continue
        _before, during = _split_timestamped(lines, baseline, window)
        if not during:
            continue
        text = "\n".join(during)
        extra_logs.append(text)
        pod_name, _, container_name = key.partition("/")
        rca.append(logs._signal_for_log(pod_name, namespace, container_name, text, window.end))

    notes = [f"{samples.samples} sample(s) every {samples.interval_s:g}s during the run"]
    late_by = (samples.first_sample - window.start).total_seconds() if samples.first_sample else 0.0
    began_late = late_by > samples.interval_s
    if began_late:
        notes.append(f"sampling began {late_by:.0f}s after the window start")
    if pods_only_sampled:
        notes.append(f"{len(pods_only_sampled)} pod(s) seen only while sampling")
    if extra_logs:
        notes.append(f"logs of {len(extra_logs)} container(s) that were gone at the end")
    notes.extend(samples.failures)
    status: Literal["ok", "partial", "failed"] = (
        "failed" if samples.samples == 0 else "partial" if samples.failures or began_late else "ok"
    )
    extra_text = "\n".join(extra_logs)
    return replace(
        collected,
        rca_signals=rca,
        window_logs="\n".join(t for t in (collected.window_logs, extra_text) if t),
        incomplete_window_logs="\n".join(
            t for t in (collected.incomplete_window_logs, extra_text) if t
        ),
        coverage=[
            *collected.coverage,
            SourceCoverage(source="loadtest", status=status, detail="; ".join(notes)),
        ],
    )


def _place_in_window(signal: Signal, window: TimeWindow) -> Optional[Signal]:
    """*signal* if the RCA rules should see it, restamped into the window when needed."""
    if signal.source.value in SNAPSHOT_SOURCES or window.contains(signal.ts):
        return signal
    first, last = signal.labels.get("first_seen"), signal.labels.get("last_seen")
    if not first or not last:
        return None
    first_seen = datetime.fromisoformat(first)
    if first_seen > window.end or datetime.fromisoformat(last) < window.start:
        return None
    return signal.model_copy(update={"ts": max(first_seen, window.start)})


def _registry_coverage(
    registered: list[str],
    exclude: frozenset[str],
    result: CollectionResult,
    settings: Settings,
    step_s: int,
    ended_ago_s: float,
    baseline: TimeWindow,
    now: datetime,
    *,
    unavailable: dict[str, str],
    tried_urls: list[str],
) -> list[SourceCoverage]:
    coverage: list[SourceCoverage] = []
    if "prometheus" in unavailable:
        coverage.append(SourceCoverage(
            source="prometheus", status="failed", detail=unavailable["prometheus"]
        ))
    elif "prometheus" not in registered:
        coverage.append(SourceCoverage(
            source="prometheus", status="skipped",
            detail=(
                f"not found (tried: {', '.join(tried_urls) or 'none'}); "
                "set SIGNALPILOT_PROMETHEUS_URL"
            ),
        ))
    for name in sorted(registered):
        if name in exclude:
            coverage.append(SourceCoverage(
                source=name, status="skipped",
                detail=(
                    f"current-state source; window ended {ended_ago_s:.0f}s ago "
                    f"(tolerance {settings.snapshot_tolerance_s}s)"
                ),
            ))
        elif name in result.failed:
            detail = next((e for e in result.errors if e.startswith(f"{name}:")), "collector failed")
            coverage.append(SourceCoverage(source=name, status="failed", detail=detail))
        elif name == "prometheus":
            notes = result.notes.get(name, [])
            coverage.append(SourceCoverage(
                source=name,
                status="partial" if notes else "ok",
                detail="; ".join([f"range query, step {step_s}s", *notes]),
            ))
        elif name == "events" and now - baseline.start > EVENT_RETENTION:
            hours = (now - baseline.start).total_seconds() / 3600
            coverage.append(SourceCoverage(
                source=name, status="partial",
                detail=f"baseline starts {hours:.1f}h ago; Kubernetes keeps events for about 1h by default",
            ))
        elif name in SNAPSHOT_SOURCES:
            coverage.append(SourceCoverage(source=name, status="ok", detail="current state at analysis time"))
        else:
            coverage.append(SourceCoverage(source=name, status="ok"))
    return coverage


def _logs_coverage(collected: WindowLogs, settings: Settings) -> SourceCoverage:
    notes: list[str] = []
    if collected.truncated:
        notes.append(f"hit the {settings.log_tail_lines}-line tail limit")
    if collected.failures:
        notes.append("could not read " + "; ".join(collected.failures))
    empty_baseline = not collected.baseline_text.strip()
    if empty_baseline:
        notes.append("baseline logs are empty; new-pattern detection skipped")
    elif collected.incomplete_window_text:
        notes.append(
            "some containers' baselines are incomplete; new-pattern detection skipped for "
            "patterns seen only in them"
        )
    notes.append("only pods that still exist can be read")
    partial = collected.truncated or bool(collected.failures) or empty_baseline
    status: Literal["ok", "partial"] = "partial" if partial else "ok"
    return SourceCoverage(source="logs", status=status, detail="; ".join(notes))

"""Auto-detect and run all available collectors."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Optional

from signalpilot.collectors.base import BaseCollector
from signalpilot.collectors.cadvisor import CAdvisorCollector
from signalpilot.collectors.events import EventsCollector
from signalpilot.collectors.kube_api import KubeApiCollector
from signalpilot.collectors.logs import LogsCollector
from signalpilot.collectors.metrics_server import MetricsServerCollector
from signalpilot.collectors.network import NetworkCollector
from signalpilot.collectors.prometheus import PrometheusCollector
from signalpilot.kubernetes.pod_selector import PodSelector, resolve_pod_selector
from signalpilot.models import Signal

logger = logging.getLogger(__name__)

_CORE_COLLECTORS = frozenset({"kube_api", "events"})

CollectorDoneCallback = Callable[[str, int, int], None]


@dataclass
class CollectionResult:
    """Outcome of running all registered collectors."""

    signals: list[Signal] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    succeeded: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    # Limitations worth reporting that are not failures: source name -> notes
    notes: dict[str, list[str]] = field(default_factory=dict)


class InsufficientDataError(RuntimeError):
    """Raised when core collectors cannot run — not when the cluster is healthy."""


class CollectorRegistry:
    """Manages a set of collectors and runs them in concert."""

    def __init__(self, settings=None) -> None:
        self._settings = settings
        self._collectors: list[BaseCollector] = []
        # Sources the operator configured that could not be reached: name -> reason
        self.unavailable: dict[str, str] = {}
        self.prometheus_tried_urls: list[str] = []

    def register(self, collector: BaseCollector) -> None:
        """Add *collector* to the registry unconditionally."""
        self._collectors.append(collector)

    def registered_names(self) -> list[str]:
        """Names of registered collectors, without re-probing availability."""
        return [c.name for c in self._collectors]

    def register_defaults(self, *, include_logs: bool = True) -> None:
        """Instantiate all built-in collectors and register available ones."""
        tail = self._settings.log_tail_lines if self._settings else 5000
        candidates: list[BaseCollector] = [
            KubeApiCollector(self._settings),
            EventsCollector(self._settings),
            MetricsServerCollector(self._settings),
            NetworkCollector(self._settings),
            CAdvisorCollector(self._settings),
            PrometheusCollector(self._settings),
        ]
        if include_logs:
            candidates.insert(3, LogsCollector(self._settings, tail_lines=tail))
        _core = {"KubeApiCollector", "EventsCollector"}
        for collector in candidates:
            try:
                available = collector.is_available()
                if available:
                    self._collectors.append(collector)
                if isinstance(collector, PrometheusCollector):
                    self.prometheus_tried_urls = collector.tried_urls
                    if not available and collector.unavailable_reason:
                        self.unavailable[collector.name] = collector.unavailable_reason
                        logger.warning(collector.unavailable_reason)
            except Exception as exc:
                cname = type(collector).__name__
                if cname in _core:
                    logger.warning("Core collector %s unavailable: %s", cname, exc)
                else:
                    logger.debug("Optional collector %s unavailable: %s", cname, exc)

    def available_collector_names(self) -> list[str]:
        """Return names of registered collectors that report as available."""
        return [c.name for c in self._collectors if c.is_available()]

    def collect_all(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        *,
        until_ts: Optional[float] = None,
        require_core: bool = True,
        pod_selector: Optional[PodSelector] = None,
        on_collector_done: Optional[CollectorDoneCallback] = None,
        exclude: frozenset[str] = frozenset(),
    ) -> CollectionResult:
        """Run registered collectors (minus *exclude*) and return combined signals + health."""
        result = CollectionResult()
        selector = pod_selector or resolve_pod_selector(
            namespace, deployment, settings=self._settings
        )
        selected = [c for c in self._collectors if c.name not in exclude]
        total = len(selected)
        done_count = 0

        def _run_collector(collector: BaseCollector) -> tuple[str, list[Signal] | None, str | None]:
            name = collector.name
            try:
                batch = collector.collect(
                    namespace=namespace,
                    deployment=deployment,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    pod_selector=selector,
                )
                return name, batch, None
            except Exception as exc:
                return name, None, str(exc)

        workers = getattr(self._settings, "collector_concurrency", 4) if self._settings else 4
        workers = max(1, min(workers, total or 1))

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_run_collector, c): c for c in selected}
            for future in as_completed(futures):
                name, batch, err = future.result()
                done_count += 1
                if on_collector_done:
                    on_collector_done(name, done_count, total)
                if err is not None:
                    msg = f"{name}: {err}"
                    result.errors.append(msg)
                    result.failed.append(name)
                    level = logging.WARNING if name in _CORE_COLLECTORS else logging.DEBUG
                    logger.log(level, "Collector %s failed: %s", name, err)
                else:
                    result.signals.extend(batch or [])
                    result.succeeded.append(name)

        for collector in selected:
            if isinstance(collector, PrometheusCollector) and collector.notes:
                result.notes[collector.name] = list(collector.notes)

        for name, reason in self.unavailable.items():
            if name not in exclude:
                result.errors.append(f"{name}: {reason}")
                result.failed.append(name)

        if require_core:
            core_registered = [c.name for c in selected if c.name in _CORE_COLLECTORS]
            core_succeeded = [n for n in result.succeeded if n in _CORE_COLLECTORS]
            core_failed = [n for n in result.failed if n in _CORE_COLLECTORS]

            if core_registered and not core_succeeded:
                raise InsufficientDataError(
                    f"Core collectors failed ({', '.join(core_failed or core_registered)}). "
                    f"Errors: {'; '.join(result.errors) or 'none'}"
                )
            if not result.succeeded:
                raise InsufficientDataError(
                    f"No collectors succeeded. Errors: {'; '.join(result.errors) or 'none'}"
                )

        return result

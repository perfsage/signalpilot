from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from signalpilot.collectors.registry import CollectorRegistry, InsufficientDataError
from signalpilot.kubernetes.pod_selector import PodSelector
from signalpilot.models import Severity, Signal, SignalKind, SignalSource, Target


def _signal() -> Signal:
    return Signal(
        ts=datetime.now(timezone.utc),
        source=SignalSource.LOGS,
        kind=SignalKind.LOG_ERROR_RATE,
        severity=Severity.INFO,
        target=Target(kind="Pod", namespace="ns", name="p1"),
        value=1.0,
        message="log",
    )


class TestCollectorRegistry:
    def test_parallel_collectors_aggregate_signals(self) -> None:
        reg = CollectorRegistry()
        kube = MagicMock()
        kube.name = "kube_api"
        kube.collect.return_value = [_signal()]
        events = MagicMock()
        events.name = "events"
        events.collect.return_value = []
        logs = MagicMock()
        logs.name = "logs"
        logs.collect.return_value = [_signal()]
        reg._collectors = [kube, events, logs]

        selector = PodSelector(namespace="ns", deployment="my-deploy")
        result = reg.collect_all("ns", "my-deploy", pod_selector=selector)
        assert len(result.signals) == 2
        assert set(result.succeeded) == {"kube_api", "events", "logs"}

    def test_core_collector_failure_raises(self) -> None:
        reg = CollectorRegistry()
        kube = MagicMock()
        kube.name = "kube_api"
        kube.collect.side_effect = RuntimeError("forbidden")
        events = MagicMock()
        events.name = "events"
        events.collect.side_effect = RuntimeError("forbidden")
        reg._collectors = [kube, events]

        with pytest.raises(InsufficientDataError):
            reg.collect_all("ns")

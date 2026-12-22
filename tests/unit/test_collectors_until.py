"""Upper time bound for collectors and registry filtering."""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Optional
from unittest.mock import MagicMock

import pytest

from signalpilot.collectors.base import BaseCollector
from signalpilot.collectors.cadvisor import CAdvisorCollector
from signalpilot.collectors.events import EventsCollector
from signalpilot.collectors.kube_api import KubeApiCollector
from signalpilot.collectors.logs import LogsCollector
from signalpilot.collectors.metrics_server import MetricsServerCollector
from signalpilot.collectors.network import NetworkCollector
from signalpilot.collectors.prometheus import PrometheusCollector
from signalpilot.collectors.registry import CollectorRegistry
from signalpilot.models import Signal
from tests.unit.conftest_k8s import ns


@pytest.mark.parametrize(
    "cls",
    [
        KubeApiCollector,
        EventsCollector,
        MetricsServerCollector,
        LogsCollector,
        CAdvisorCollector,
        NetworkCollector,
        PrometheusCollector,
    ],
)
def test_every_collector_accepts_until_ts(cls: type) -> None:
    params = inspect.signature(cls.collect).parameters
    assert "until_ts" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _event(ts: str) -> SimpleNamespace:
    return ns({
        "type": "Warning",
        "reason": "BackOff",
        "message": "back-off restarting",
        "last_timestamp": ts,
        "involved_object": {"kind": "Pod", "name": "api-1"},
    })


def test_events_after_until_are_dropped() -> None:
    collector = EventsCollector()
    api = MagicMock()
    api.list_namespaced_event.return_value = SimpleNamespace(
        items=[_event("2026-12-22T14:10:00Z"), _event("2026-12-22T14:40:00Z")]
    )
    collector._api = api
    since = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc).timestamp()
    until = datetime(2026, 12, 22, 14, 30, tzinfo=timezone.utc).timestamp()
    signals = collector.collect("shop", since_ts=since, until_ts=until)
    assert [s.ts.minute for s in signals] == [10]


class _Recorder(BaseCollector):
    def __init__(self, name: str) -> None:
        self.name = name
        self.calls: list[tuple[Optional[float], Optional[float]]] = []

    def is_available(self) -> bool:
        return True

    def collect(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        until_ts: Optional[float] = None,
        **kwargs: Any,
    ) -> list[Signal]:
        self.calls.append((since_ts, until_ts))
        return []


def test_registry_passes_until_and_honours_exclude() -> None:
    registry = CollectorRegistry()
    prometheus, kube = _Recorder("prometheus"), _Recorder("kube_api")
    registry.register(prometheus)
    registry.register(kube)
    result = registry.collect_all(
        "shop",
        since_ts=1.0,
        until_ts=2.0,
        require_core=False,
        pod_selector=MagicMock(),
        exclude=frozenset({"kube_api"}),
    )
    assert prometheus.calls == [(1.0, 2.0)]
    assert kube.calls == []
    assert result.succeeded == ["prometheus"]
    assert registry.registered_names() == ["prometheus", "kube_api"]

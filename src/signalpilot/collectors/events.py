"""Kubernetes Events collector – surfaces Warning events as Signals."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from kubernetes import client

from signalpilot.collectors.base import BaseCollector
from signalpilot.collectors.kube_api import _load_kube_config, _parse_ts
from signalpilot.kubernetes.pod_selector import PodSelector, resolve_pod_selector
from signalpilot.models import (
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)


class EventsCollector(BaseCollector):
    """Collects Kubernetes events as Signals (Warning → HIGH, Normal → INFO)."""

    name = "events"

    def __init__(self, settings=None) -> None:
        self._settings = settings
        self._api: Optional[client.CoreV1Api] = None

    def _get_api(self) -> client.CoreV1Api:
        if self._api is None:
            _load_kube_config(self._settings)
            self._api = client.CoreV1Api()
        return self._api

    def is_available(self) -> bool:
        try:
            self._get_api().list_namespace(limit=1)
            return True
        except Exception:
            return False

    def collect(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        pod_selector: Optional[PodSelector] = None,
        until_ts: Optional[float] = None,
    ) -> list[Signal]:
        api = self._get_api()
        selector = pod_selector or resolve_pod_selector(
            namespace, deployment, settings=self._settings
        )

        event_list = api.list_namespaced_event(namespace=namespace)

        now = datetime.now(timezone.utc)
        cutoff = (
            datetime.fromtimestamp(since_ts, tz=timezone.utc)
            if since_ts
            else now - timedelta(hours=1)
        )
        upper = datetime.fromtimestamp(until_ts, tz=timezone.utc) if until_ts else None

        signals: list[Signal] = []
        for event in event_list.items:
            involved = getattr(event, "involved_object", None)
            obj_kind = getattr(involved, "kind", "Unknown") if involved else "Unknown"
            obj_name = getattr(involved, "name", "") if involved else ""

            if deployment and not selector.matches_involved_object(obj_kind, obj_name):
                continue

            event_type = getattr(event, "type", "Normal") or "Normal"
            severity = Severity.HIGH if event_type == "Warning" else Severity.INFO

            first_raw = (
                getattr(event, "first_timestamp", None) or getattr(event, "event_time", None)
            )
            last_raw = (
                getattr(event, "last_timestamp", None)
                or getattr(getattr(event, "series", None), "last_observed_time", None)
                or getattr(event, "event_time", None)
            )
            last_seen = _parse_ts(last_raw or first_raw)
            first_seen = _parse_ts(first_raw) if first_raw else last_seen

            # Keep any event whose [first, last] range overlaps [cutoff, upper].
            if last_seen < cutoff:
                continue
            if upper is not None and first_seen > upper:
                continue
            event_ts = last_seen
            if upper is not None and last_seen > upper:
                event_ts = max(first_seen, cutoff)

            reason = getattr(event, "reason", "") or ""
            message = getattr(event, "message", "") or ""

            target = Target(kind=obj_kind, namespace=namespace, name=obj_name)
            text = f"{reason}: {message}"
            if first_seen != last_seen:
                text += f" (first seen {first_seen.isoformat()}, last seen {last_seen.isoformat()})"

            signals.append(
                Signal(
                    ts=event_ts,
                    source=SignalSource.EVENTS,
                    kind=SignalKind.EVENT,
                    severity=severity,
                    target=target,
                    message=text,
                    labels={
                        "first_seen": first_seen.isoformat(),
                        "last_seen": last_seen.isoformat(),
                    },
                )
            )

        return signals

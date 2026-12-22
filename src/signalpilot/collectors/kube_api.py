"""Kubernetes API collector – pod restarts, OOMKills, CrashLoops, probe failures."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from kubernetes import client
from kubernetes import config as kube_config
from kubernetes.config.config_exception import ConfigException

from signalpilot.collectors.base import BaseCollector
from signalpilot.kubernetes.pod_selector import PodSelector, resolve_pod_selector
from signalpilot.models import (
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)

IMAGE_ERROR_REASONS = ("ImagePullBackOff", "ErrImagePull", "InvalidImageName")
START_UP_REASONS = ("ContainerCreating", "PodInitializing")
# A pod still starting up after this long is reported as stuck.
START_UP_GRACE_S = 300
# Without an analysed period, a failed pod older than this is history.
FAILED_POD_RECENT_S = 3600


def _waiting_signal(status, target: Target, ts: datetime, stuck: bool, label: str) -> Optional[Signal]:
    """The signal for a waiting container, or None while it is starting up normally.

    CrashLoopBackOff is handled by the caller, which has the restart history.
    """
    waiting = getattr(getattr(status, "state", None), "waiting", None)
    reason = (getattr(waiting, "reason", None) or "") if waiting else ""
    if not reason or reason == "CrashLoopBackOff" or (reason in START_UP_REASONS and not stuck):
        return None
    if reason in IMAGE_ERROR_REASONS:
        kind, message = SignalKind.IMAGE_PULL_ERROR, f"{label} {status.name}: {reason}"
    else:
        detail = getattr(waiting, "message", None)
        kind = SignalKind.CONTAINER_UNAVAILABLE
        message = f"{label} {status.name} cannot start: {reason}" + (f": {detail[:200]}" if detail else "")
    return Signal(
        ts=ts, source=SignalSource.KUBE_API, kind=kind, severity=Severity.HIGH,
        target=target, message=message,
    )


def _replaces(pod) -> Optional[tuple[str, Optional[str]]]:
    """What a healthy pod stands in for: its controller, and in an indexed Job only that index."""
    owners = getattr(pod.metadata, "owner_references", None) or []
    uid = next((o.uid for o in owners if getattr(o, "controller", False)), None)
    if uid is None:
        return None
    annotations = getattr(pod.metadata, "annotations", None) or {}
    if not isinstance(annotations, dict):
        annotations = vars(annotations)
    return uid, annotations.get("batch.kubernetes.io/job-completion-index")


def _sidecars(pod) -> set[str]:
    """Init containers that keep running beside the app (native sidecars)."""
    containers = getattr(pod.spec, "init_containers", None) or []
    return {c.name for c in containers if getattr(c, "restart_policy", None) == "Always"}


def _is_healthy(pod) -> bool:
    if not pod.status:
        return False
    return pod.status.phase == "Succeeded" or any(
        c.type == "Ready" and c.status == "True" for c in pod.status.conditions or []
    )


def _latest(times: list) -> Optional[datetime]:
    return max((_parse_ts(t) for t in times if t), default=None)


def _changed_at(conditions: list, created: datetime) -> datetime:
    """When the pod last moved on; creation alone says nothing about a re-placed or restarted pod."""
    return _latest([getattr(c, "last_transition_time", None) for c in conditions]) or created


def _failed_at(statuses: list, conditions: list, created: datetime) -> datetime:
    ended = [getattr(getattr(s, "state", None), "terminated", None) for s in statuses]
    return _latest([getattr(t, "finished_at", None) for t in ended if t]) or _changed_at(conditions, created)


def _parse_ts(ts) -> datetime:
    """Coerce various timestamp representations to an aware datetime."""
    if ts is None:
        return datetime.now(timezone.utc)
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, str):
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return datetime.now(timezone.utc)


def _load_kube_config(settings=None) -> None:
    """Load kubeconfig from settings path, in-cluster env, or default location."""
    if settings and getattr(settings, "kubeconfig", None):
        kube_config.load_kube_config(
            config_file=settings.kubeconfig,
            context=getattr(settings, "kube_context", None),
        )
        return
    try:
        kube_config.load_incluster_config()
    except ConfigException:
        kube_config.load_kube_config(
            context=getattr(settings, "kube_context", None) if settings else None
        )


class KubeApiCollector(BaseCollector):
    """Collects pod-level health signals via the Kubernetes REST API."""

    name = "kube_api"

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
        pod_list = api.list_namespaced_pod(
            namespace=namespace, label_selector=selector.label_selector
        )

        signals: list[Signal] = []
        now = datetime.now(timezone.utc)
        failed_since = (
            datetime.fromtimestamp(since_ts, timezone.utc)
            if since_ts is not None else now - timedelta(seconds=FAILED_POD_RECENT_S)
        )
        recovered = {_replaces(p) for p in pod_list.items if _is_healthy(p)} - {None}

        for pod in pod_list.items:
            pod_name = pod.metadata.name
            pod_ts = _parse_ts(pod.metadata.creation_timestamp)
            target = Target(kind="Pod", namespace=namespace, name=pod_name)

            conditions = (pod.status.conditions if pod.status else None) or []
            cs_list = (pod.status.container_statuses if pod.status else None) or []

            phase = (pod.status.phase if pod.status else None) or ""
            if phase == "Failed":
                # A failed pod stays in the namespace long after it has been dealt with.
                statuses = [*(getattr(pod.status, "init_container_statuses", None) or []), *cs_list]
                if _replaces(pod) in recovered or _failed_at(statuses, conditions, pod_ts) < failed_since:
                    continue
            stuck = (
                phase != "Failed"
                and (now - _changed_at(conditions, pod_ts)).total_seconds() > START_UP_GRACE_S
            )

            # Pending pods that the scheduler has not placed. A placed pod that is still
            # Pending is waiting on a container, which the checks below report.
            scheduled = any(c.type == "PodScheduled" and c.status == "True" for c in conditions)
            if phase == "Pending" and not scheduled:
                signals.append(
                    Signal(
                        ts=pod_ts,
                        source=SignalSource.KUBE_API,
                        kind=SignalKind.PENDING_POD,
                        severity=Severity.HIGH,
                        target=target,
                        message=f"Pod {pod_name} is in Pending state",
                    )
                )
                # Emit a second corroborating signal from pod resource requests
                containers = getattr(pod.spec, "containers", []) or []
                total_cpu_req = 0.0
                total_mem_req = 0
                for c in containers:
                    res = getattr(c, "resources", None)
                    reqs = getattr(res, "requests", None) if res else None
                    if reqs:
                        try:
                            cpu_str = reqs.get("cpu", "0")
                            total_cpu_req += _parse_cpu_req(cpu_str)
                        except Exception:
                            pass
                        try:
                            mem_str = reqs.get("memory", "0")
                            total_mem_req += _parse_mem_req(mem_str)
                        except Exception:
                            pass
                if total_cpu_req > 0 or total_mem_req > 0:
                    signals.append(Signal(
                        ts=pod_ts,
                        source=SignalSource.KUBE_API,
                        kind=SignalKind.NODE_CONDITION,
                        severity=Severity.HIGH,
                        target=target,
                        value=total_cpu_req,
                        message=(
                            f"Pod {pod_name} requests "
                            f"{total_cpu_req:.0f}m CPU, {total_mem_req // (1024**2):.0f}Mi memory — "
                            "pod is unschedulable (no node has capacity)"
                        ),
                    ))

            # Probe failures: a container that is running but not ready. Containers that are
            # waiting or terminated are reported by their own state below.
            running_unready = any(
                getattr(getattr(cs, "state", None), "running", None) and not getattr(cs, "ready", False)
                for cs in cs_list
            )
            for cond in conditions:
                if (
                    cond.type == "ContainersReady" and cond.status == "False"
                    and phase != "Failed" and (running_unready or not cs_list)
                ):
                    reason = getattr(cond, "reason", None) or "unknown"
                    signals.append(
                        Signal(
                            ts=pod_ts,
                            source=SignalSource.KUBE_API,
                            kind=SignalKind.PROBE_FAILURE,
                            severity=Severity.HIGH,
                            target=target,
                            message=f"ContainersReady=False reason={reason}",
                        )
                    )
                    break

            # Per-container status checks
            for cs in cs_list:
                ct = Target(
                    kind="Pod",
                    namespace=namespace,
                    name=pod_name,
                    container=cs.name,
                )

                # Restart count
                restart_count = getattr(cs, "restart_count", 0) or 0
                if restart_count > 0:
                    if restart_count >= 10:
                        sev = Severity.CRITICAL
                    elif restart_count >= 5:
                        sev = Severity.HIGH
                    else:
                        sev = Severity.MEDIUM
                    signals.append(
                        Signal(
                            ts=pod_ts,
                            source=SignalSource.KUBE_API,
                            kind=SignalKind.RESTART,
                            severity=sev,
                            target=ct,
                            value=float(restart_count),
                            message=f"Container {cs.name} restarted {restart_count} times",
                        )
                    )

                # Compute waiting state early (used in crash-loop heuristics below)
                _state_early = getattr(cs, "state", None)
                _waiting_early = getattr(_state_early, "waiting", None) if _state_early else None
                _waiting_reason_early = getattr(_waiting_early, "reason", "") if _waiting_early else ""

                # CrashLoop via restart history (catches brief Running phase between crashes)
                # If restart_count >= 3 and last termination was Error (not OOM), it's a crashloop
                if restart_count >= 3:
                    last_state_chk = getattr(cs, "last_state", None)
                    last_term_chk = getattr(last_state_chk, "terminated", None) if last_state_chk else None
                    last_reason = getattr(last_term_chk, "reason", "") if last_term_chk else ""
                    # Only emit CRASH_LOOP here if waiting state didn't already emit it
                    if _waiting_reason_early != "CrashLoopBackOff" and last_reason not in ("OOMKilled", "Completed"):
                        signals.append(Signal(
                            ts=pod_ts,
                            source=SignalSource.KUBE_API,
                            kind=SignalKind.CRASH_LOOP,
                            severity=Severity.CRITICAL,
                            target=ct,
                            value=float(restart_count),
                            message=f"Container {cs.name} crash-looping ({restart_count} restarts, last exit: {last_reason or 'Error'})",
                        ))

                # OOMKilled from last termination
                last_state = getattr(cs, "last_state", None)
                last_term = (
                    getattr(last_state, "terminated", None) if last_state else None
                )
                if last_term and getattr(last_term, "reason", None) == "OOMKilled":
                    signals.append(
                        Signal(
                            ts=pod_ts,
                            source=SignalSource.KUBE_API,
                            kind=SignalKind.OOM_KILLED,
                            severity=Severity.CRITICAL,
                            target=ct,
                            message=f"Container {cs.name} last terminated due to OOMKilled",
                        )
                    )

                # Waiting-state reason checks
                state = getattr(cs, "state", None)
                waiting = getattr(state, "waiting", None) if state else None
                if waiting:
                    reason = getattr(waiting, "reason", None) or ""
                    if reason == "CrashLoopBackOff":
                        signals.append(
                            Signal(
                                ts=pod_ts,
                                source=SignalSource.KUBE_API,
                                kind=SignalKind.CRASH_LOOP,
                                severity=Severity.CRITICAL,
                                target=ct,
                                message=f"Container {cs.name} is in CrashLoopBackOff",
                            )
                        )
            # Init container status checks — emit CRASH_LOOP with "init" context
            before_init = len(signals)
            init_cs_list = (
                getattr(pod.status, "init_container_statuses", None)
                if pod.status else None
            ) or []
            sidecars = _sidecars(pod)
            # Sidecars are stopped, often with 137 or 143, once their pod is finishing.
            finishing = phase in ("Succeeded", "Failed") or bool(getattr(pod.metadata, "deletion_timestamp", None))
            for ics in init_cs_list:
                if ics.name in sidecars:
                    healthy = getattr(ics, "ready", False) and getattr(ics.state, "running", None)
                    if finishing or healthy:
                        continue
                ics_target = Target(
                    kind="Pod",
                    namespace=namespace,
                    name=pod_name,
                    container=ics.name,
                )
                ics_state = getattr(ics, "state", None)
                ics_waiting = getattr(ics_state, "waiting", None) if ics_state else None
                ics_waiting_reason = getattr(ics_waiting, "reason", "") if ics_waiting else ""
                ics_last = getattr(ics, "last_state", None)
                ics_last_term = getattr(ics_last, "terminated", None) if ics_last else None
                ics_term = getattr(ics_state, "terminated", None) if ics_state else None
                if ics_term and getattr(ics_term, "exit_code", 0) == 0:
                    continue  # it succeeded, whatever happened on earlier attempts
                ics_ended = ics_term or ics_last_term
                ics_exit_code = getattr(ics_ended, "exit_code", 0) if ics_ended else 0

                if ics_waiting_reason == "CrashLoopBackOff" or ics_exit_code != 0:
                    signals.append(Signal(
                        ts=pod_ts,
                        source=SignalSource.KUBE_API,
                        kind=SignalKind.CRASH_LOOP,
                        severity=Severity.CRITICAL,
                        target=ics_target,
                        value=float(getattr(ics, "restart_count", 0) or 0),
                        message=(
                            f"Init container {ics.name} failed "
                            f"(exit_code={ics_exit_code}, reason={ics_waiting_reason or 'Error'})"
                            " [init:fail]"
                        ),
                    ))
                elif other := _waiting_signal(ics, ics_target, pod_ts, stuck, "Init container"):
                    # A later init container waits on the earlier ones; that is not its fault.
                    if ics_waiting_reason != "PodInitializing":
                        signals.append(other)

            # Containers that are waiting to start. PodInitializing is left to the init
            # container signal when there is one.
            explained_by_init = len(signals) > before_init
            for cs in cs_list:
                waiting = getattr(getattr(cs, "state", None), "waiting", None)
                if explained_by_init and waiting and waiting.reason == "PodInitializing":
                    continue
                target = Target(kind="Pod", namespace=namespace, name=pod_name, container=cs.name)
                if signal := _waiting_signal(cs, target, pod_ts, stuck, "Container"):
                    signals.append(signal)

            if phase == "Failed" and not explained_by_init:
                ran = [s for s in init_cs_list if s.name not in sidecars]
                signals.extend(_failed_signals(pod, [*ran, *cs_list], target_name=pod_name,
                                               namespace=namespace, ts=pod_ts))

        return signals


def _failed_signals(pod, statuses: list, target_name: str, namespace: str, ts: datetime) -> list[Signal]:
    """A pod that has stopped for good: the containers that exited with an error, else the pod."""
    signals = []
    for status in statuses:
        ended = getattr(getattr(status, "state", None), "terminated", None)
        code = getattr(ended, "exit_code", 0) if ended else 0
        if code:
            signals.append(Signal(
                ts=ts, source=SignalSource.KUBE_API, kind=SignalKind.CONTAINER_UNAVAILABLE,
                severity=Severity.HIGH,
                target=Target(kind="Pod", namespace=namespace, name=target_name, container=status.name),
                message=(
                    f"Container {status.name} failed: {getattr(ended, 'reason', None) or 'Error'} "
                    f"(exit code {code})"
                ),
            ))
    if signals:
        return signals
    reason = getattr(pod.status, "reason", None) or "unknown reason"
    return [Signal(
        ts=ts, source=SignalSource.KUBE_API, kind=SignalKind.CONTAINER_UNAVAILABLE,
        severity=Severity.HIGH,
        target=Target(kind="Pod", namespace=namespace, name=target_name),
        message=f"Pod {target_name} failed: {reason}",
    )]


def _parse_cpu_req(value: str) -> float:
    """Parse Kubernetes CPU string to millicores (e.g. '500m' → 500.0, '1' → 1000.0)."""
    value = value.strip()
    if value.endswith("m"):
        return float(value[:-1])
    return float(value) * 1000


def _parse_mem_req(value: str) -> int:
    """Parse Kubernetes memory string to bytes (e.g. '128Mi' → 134217728)."""
    value = value.strip()
    units = {"Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4, "": 1}
    for suffix, mult in sorted(units.items(), key=lambda x: -len(x[0])):
        if suffix and value.endswith(suffix):
            return int(value[: -len(suffix)]) * mult
    return int(value) if value.isdigit() else 0

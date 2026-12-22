"""Unit tests for KubeApiCollector using recorded K8s fixture data."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from signalpilot.collectors.kube_api import KubeApiCollector
from signalpilot.kubernetes.pod_selector import PodSelector
from signalpilot.models import Severity, SignalKind
from tests.unit.conftest_k8s import make_pod_list

FIXTURES = Path(__file__).parent.parent / "fixtures" / "k8s"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _make_collector_with_mock(fixture_name: str) -> tuple[KubeApiCollector, MagicMock]:
    collector = KubeApiCollector()
    mock_api = MagicMock()
    mock_api.list_namespaced_pod.return_value = make_pod_list(load(fixture_name))
    collector._api = mock_api
    return collector, mock_api


class TestKubeApiCollector:
    def test_healthy_pods_no_signals(self):
        collector, _ = _make_collector_with_mock("pods_healthy.json")
        signals = collector.collect("default")
        # Healthy pods: no restarts, running – expect zero signals
        assert signals == []

    def test_crashloop_detected(self):
        collector, _ = _make_collector_with_mock("pods_crashloop.json")
        signals = collector.collect("default")
        kinds = [s.kind for s in signals]
        assert SignalKind.CRASH_LOOP in kinds

    def test_crashloop_severity_critical(self):
        collector, _ = _make_collector_with_mock("pods_crashloop.json")
        signals = collector.collect("default")
        crash = next(s for s in signals if s.kind == SignalKind.CRASH_LOOP)
        assert crash.severity == Severity.CRITICAL

    def test_restart_detected_on_crashloop(self):
        """CrashLoop pod also has restart_count=5 → RESTART signal emitted."""
        collector, _ = _make_collector_with_mock("pods_crashloop.json")
        signals = collector.collect("default")
        kinds = [s.kind for s in signals]
        assert SignalKind.RESTART in kinds

    def test_restart_value_matches_fixture(self):
        collector, _ = _make_collector_with_mock("pods_crashloop.json")
        signals = collector.collect("default")
        restart = next(s for s in signals if s.kind == SignalKind.RESTART)
        assert restart.value == 5.0

    def test_oom_detected(self):
        collector, _ = _make_collector_with_mock("pods_oom.json")
        signals = collector.collect("default")
        kinds = [s.kind for s in signals]
        assert SignalKind.OOM_KILLED in kinds

    def test_oom_severity(self):
        collector, _ = _make_collector_with_mock("pods_oom.json")
        signals = collector.collect("default")
        oom = next(s for s in signals if s.kind == SignalKind.OOM_KILLED)
        assert oom.severity == Severity.CRITICAL

    def test_imagepull_detected(self):
        collector, _ = _make_collector_with_mock("pods_imagepull.json")
        signals = collector.collect("default")
        kinds = [s.kind for s in signals]
        assert SignalKind.IMAGE_PULL_ERROR in kinds

    def test_imagepull_message_contains_reason(self):
        collector, _ = _make_collector_with_mock("pods_imagepull.json")
        signals = collector.collect("default")
        img_sig = next(s for s in signals if s.kind == SignalKind.IMAGE_PULL_ERROR)
        assert "ImagePullBackOff" in img_sig.message

    def test_pending_pod_detected(self):
        collector, _ = _make_collector_with_mock("pods_pending.json")
        signals = collector.collect("default")
        kinds = [s.kind for s in signals]
        assert SignalKind.PENDING_POD in kinds

    def test_pending_pod_severity_high(self):
        collector, _ = _make_collector_with_mock("pods_pending.json")
        signals = collector.collect("default")
        pending = next(s for s in signals if s.kind == SignalKind.PENDING_POD)
        assert pending.severity == Severity.HIGH

    def test_probe_failure_detected(self):
        collector, _ = _make_collector_with_mock("pods_probe_fail.json")
        signals = collector.collect("default")
        kinds = [s.kind for s in signals]
        assert SignalKind.PROBE_FAILURE in kinds

    def test_probe_failure_target_has_no_container(self):
        """PROBE_FAILURE targets the pod, not a specific container."""
        collector, _ = _make_collector_with_mock("pods_probe_fail.json")
        signals = collector.collect("default")
        probe = next(s for s in signals if s.kind == SignalKind.PROBE_FAILURE)
        assert probe.target.container is None

    def test_deployment_label_selector_passed(self):
        """When deployment is specified, label_selector is forwarded to the API."""
        collector, mock_api = _make_collector_with_mock("pods_healthy.json")
        selector = PodSelector(namespace="default", deployment="api-server", label_selector="app=api-server")
        collector.collect("default", deployment="api-server", pod_selector=selector)
        mock_api.list_namespaced_pod.assert_called_once_with(
            namespace="default", label_selector="app=api-server"
        )

    def test_source_is_kube_api(self):
        from signalpilot.models import SignalSource
        collector, _ = _make_collector_with_mock("pods_crashloop.json")
        signals = collector.collect("default")
        assert all(s.source == SignalSource.KUBE_API for s in signals)

    def test_is_available_returns_false_on_exception(self):
        collector = KubeApiCollector()
        mock_api = MagicMock()
        mock_api.list_namespace.side_effect = Exception("connection refused")
        collector._api = mock_api
        assert collector.is_available() is False

    def test_is_available_returns_true_on_success(self):
        collector = KubeApiCollector()
        mock_api = MagicMock()
        mock_api.list_namespace.return_value = MagicMock()
        collector._api = mock_api
        assert collector.is_available() is True


def _collect_pod(phase: str, conditions: list[dict], container_state: dict) -> list:
    collector = KubeApiCollector()
    collector._api = MagicMock()
    collector._api.list_namespaced_pod.return_value = make_pod_list({"items": [{
        "metadata": {"name": "p", "namespace": "default", "creation_timestamp": "2024-06-01T13:00:00Z"},
        "spec": {"containers": []},
        "status": {
            "phase": phase,
            "conditions": conditions,
            "container_statuses": [{
                "name": "app", "ready": False, "restart_count": 0, "last_state": None,
                "state": {"running": None, "waiting": None, "terminated": None, **container_state},
            }],
        },
    }]})
    return [s.kind for s in collector.collect("default")]


_NOT_READY = {"type": "ContainersReady", "status": "False", "reason": "ContainersNotReady"}
_SCHEDULED = {"type": "PodScheduled", "status": "True", "reason": None}


def test_a_scheduled_pod_waiting_for_its_image_is_neither_unschedulable_nor_a_probe_failure():
    kinds = _collect_pod(
        "Pending", [_SCHEDULED, _NOT_READY], {"waiting": {"reason": "ImagePullBackOff"}}
    )
    assert kinds == [SignalKind.IMAGE_PULL_ERROR]


def test_a_crash_looping_container_is_not_reported_as_a_probe_failure():
    kinds = _collect_pod(
        "Running", [_SCHEDULED, _NOT_READY], {"waiting": {"reason": "CrashLoopBackOff"}}
    )
    assert kinds == [SignalKind.CRASH_LOOP]


def test_a_running_container_that_is_not_ready_is_a_probe_failure():
    kinds = _collect_pod("Running", [_SCHEDULED, _NOT_READY], {"running": {"started_at": None}})
    assert kinds == [SignalKind.PROBE_FAILURE]


def _waiting(reason: str, message: str = "") -> dict:
    return {"running": None, "waiting": {"reason": reason, "message": message}, "terminated": None}


def _status(name: str, state: dict, restart_count: int = 0) -> dict:
    return {"name": name, "ready": False, "restart_count": restart_count, "last_state": None, "state": state}


def _signals(containers: list[dict], init: list[dict] | None = None, created: str = "2024-06-01T13:00:00Z") -> list:
    collector = KubeApiCollector()
    collector._api = MagicMock()
    collector._api.list_namespaced_pod.return_value = make_pod_list({"items": [{
        "metadata": {"name": "p", "namespace": "default", "creation_timestamp": created},
        "spec": {"containers": []},
        "status": {
            "phase": "Pending",
            "conditions": [_SCHEDULED, _NOT_READY],
            "container_statuses": containers,
            "init_container_statuses": init or [],
        },
    }]})
    return collector.collect("default")


def _summary(signals: list) -> list[tuple]:
    return [(s.kind, s.target.container) for s in signals]


@pytest.mark.parametrize("reason", ["ImagePullBackOff", "ErrImagePull", "InvalidImageName"])
def test_an_init_container_that_cannot_pull_its_image_is_reported(reason: str) -> None:
    signals = _signals([_status("app", _waiting("PodInitializing"))], init=[_status("setup", _waiting(reason))])
    assert _summary(signals) == [(SignalKind.IMAGE_PULL_ERROR, "setup")]


def test_an_invalid_image_name_is_an_image_error() -> None:
    assert _summary(_signals([_status("app", _waiting("InvalidImageName"))])) == [
        (SignalKind.IMAGE_PULL_ERROR, "app")
    ]


@pytest.mark.parametrize("reason", ["CreateContainerConfigError", "CreateContainerError", "RunContainerError"])
def test_a_container_that_cannot_start_is_reported_with_its_reason(reason: str) -> None:
    signals = _signals([_status("app", _waiting(reason, "image will run as root"))])
    assert _summary(signals) == [(SignalKind.CONTAINER_UNAVAILABLE, "app")]
    assert signals[0].message == f"Container app cannot start: {reason}: image will run as root"


def test_an_init_container_that_cannot_start_is_reported() -> None:
    signals = _signals(
        [_status("app", _waiting("PodInitializing"))],
        init=[_status("setup", _waiting("CreateContainerConfigError"))],
    )
    assert _summary(signals) == [(SignalKind.CONTAINER_UNAVAILABLE, "setup")]


@pytest.mark.parametrize("reason", ["ContainerCreating", "PodInitializing"])
def test_normal_start_up_is_reported_only_once_it_is_stuck(reason: str) -> None:
    now = datetime.now(timezone.utc).isoformat()
    assert _signals([_status("app", _waiting(reason))], created=now) == []
    stuck = _signals([_status("app", _waiting(reason))])
    assert _summary(stuck) == [(SignalKind.CONTAINER_UNAVAILABLE, "app")]


def test_a_failed_pod_is_reported_with_its_exit_code_not_as_a_probe_failure() -> None:
    collector = KubeApiCollector()
    collector._api = MagicMock()
    collector._api.list_namespaced_pod.return_value = make_pod_list({"items": [{
        "metadata": {"name": "job-1", "namespace": "default", "creation_timestamp": "2024-06-01T13:00:00Z"},
        "spec": {"containers": []},
        "status": {
            "phase": "Failed",
            "conditions": [_SCHEDULED, _NOT_READY],
            "container_statuses": [_status("app", {
                "running": None, "waiting": None,
                "terminated": {"reason": "Error", "exit_code": 1, "finished_at": _ago(minutes=1)},
            })],
        },
    }]})
    signals = collector.collect("default")
    assert _summary(signals) == [(SignalKind.CONTAINER_UNAVAILABLE, "app")]
    assert signals[0].message == "Container app failed: Error (exit code 1)"


def _ago(**delta) -> str:
    return (datetime.now(timezone.utc) - timedelta(**delta)).isoformat()


def _exited(code: int, finished: str) -> dict:
    return {
        "running": None, "waiting": None,
        "terminated": {"reason": "Error" if code else "Completed", "exit_code": code, "finished_at": finished},
    }


def _pod(name: str, phase: str, status: dict, owner: str | None = None, created: str | None = None) -> dict:
    metadata = {"name": name, "namespace": "default", "creation_timestamp": created or _ago(days=10)}
    if owner:
        metadata["owner_references"] = [{"uid": owner, "kind": "ReplicaSet", "controller": True}]
    return {"metadata": metadata, "spec": {"containers": []}, "status": {"phase": phase, **status}}


def _collect(*pods: dict, since_ts: float | None = None) -> list:
    collector = KubeApiCollector()
    collector._api = MagicMock()
    collector._api.list_namespaced_pod.return_value = make_pod_list({"items": list(pods)})
    return collector.collect("default", since_ts=since_ts)


def _failed(name: str, finished: str, owner: str | None = None) -> dict:
    return _pod(name, "Failed", {
        "conditions": [_SCHEDULED, _NOT_READY], "container_statuses": [_status("app", _exited(1, finished))],
    }, owner)


def test_a_failed_pod_from_days_ago_is_history() -> None:
    assert _collect(_failed("job-1", _ago(days=10))) == []


def test_a_failed_pod_inside_the_analysed_period_is_reported() -> None:
    since = (datetime.now(timezone.utc) - timedelta(hours=6)).timestamp()
    signals = _collect(_failed("job-1", _ago(hours=3)), since_ts=since)
    assert _summary(signals) == [(SignalKind.CONTAINER_UNAVAILABLE, "app")]


@pytest.mark.parametrize("phase", ["Running", "Succeeded"])
def test_a_failed_pod_whose_owner_has_recovered_is_not_reported(phase: str) -> None:
    ready = {"type": "Ready", "status": "True", "reason": None}
    other = _pod("job-2", phase, {"conditions": [ready], "container_statuses": []}, owner="u1")
    assert _collect(_failed("job-1", _ago(minutes=5), owner="u1"), other) == []


def test_an_evicted_pod_is_dated_by_its_conditions() -> None:
    disrupted = {"type": "DisruptionTarget", "status": "True", "reason": "x", "last_transition_time": _ago(days=10)}
    assert _collect(_pod("api-1", "Failed", {"reason": "Evicted", "conditions": [disrupted], "container_statuses": []})) == []


def test_a_failed_init_container_is_the_cause_even_while_the_app_shows_initializing() -> None:
    signals = _collect(_pod("job-1", "Failed", {
        "conditions": [_SCHEDULED],
        "init_container_statuses": [_status("migrate", _exited(1, _ago(minutes=2)))],
        "container_statuses": [_status("app", _waiting("PodInitializing"))],
    }))
    assert _summary(signals) == [(SignalKind.CRASH_LOOP, "migrate")]
    assert "exit_code=1" in signals[0].message


def test_an_init_container_that_succeeded_on_retry_is_not_a_failure() -> None:
    status = _status("migrate", _exited(0, _ago(days=1)), restart_count=1)
    status["last_state"] = {"terminated": {"exit_code": 1}}
    signals = _collect(_pod("api-1", "Running", {
        "conditions": [_SCHEDULED], "init_container_statuses": [status], "container_statuses": [],
    }))
    assert signals == []


def test_a_slow_scheduled_pod_is_not_stuck_right_after_it_is_placed() -> None:
    placed = {**_SCHEDULED, "last_transition_time": _ago(seconds=20)}
    signals = _collect(_pod("api-1", "Pending", {
        "conditions": [placed], "container_statuses": [_status("app", _waiting("ContainerCreating"))],
    }, created=_ago(minutes=6)))
    assert signals == []


def _running(ready: bool, last_exit: int) -> dict:
    status = _status("proxy", {"running": {"started_at": None}, "waiting": None, "terminated": None}, 1)
    status["ready"] = ready
    status["last_state"] = {"terminated": {"exit_code": last_exit}}
    return status


def _with_sidecar(pod: dict) -> dict:
    pod["spec"]["init_containers"] = [{"name": "proxy", "restart_policy": "Always"}]
    return pod


@pytest.mark.parametrize("code", [137, 143])
def test_a_sidecar_stopped_when_its_job_completed_is_not_a_failure(code: int) -> None:
    pod = _pod("job-1", "Succeeded", {
        "conditions": [_SCHEDULED], "container_statuses": [_status("app", _exited(0, _ago(minutes=1)))],
        "init_container_statuses": [_status("proxy", _exited(code, _ago(minutes=1)))],
    })
    assert _collect(_with_sidecar(pod)) == []


def test_a_failed_job_blames_the_app_and_not_the_sidecar_it_stopped() -> None:
    pod = _pod("job-1", "Failed", {
        "conditions": [_SCHEDULED], "container_statuses": [_status("app", _exited(1, _ago(minutes=1)))],
        "init_container_statuses": [_status("proxy", _exited(137, _ago(minutes=1)))],
    })
    signals = _collect(_with_sidecar(pod))
    assert _summary(signals) == [(SignalKind.CONTAINER_UNAVAILABLE, "app")]


def test_a_healthy_sidecar_that_restarted_once_is_not_a_failure() -> None:
    pod = _pod("api-1", "Running", {
        "conditions": [_SCHEDULED], "container_statuses": [],
        "init_container_statuses": [_running(True, 255)],
    })
    assert _collect(_with_sidecar(pod)) == []


def test_a_crash_looping_sidecar_is_still_reported() -> None:
    pod = _pod("api-1", "Running", {
        "conditions": [_SCHEDULED], "container_statuses": [],
        "init_container_statuses": [_status("proxy", _waiting("CrashLoopBackOff"), 4)],
    })
    assert _summary(_collect(_with_sidecar(pod))) == [(SignalKind.CRASH_LOOP, "proxy")]


def test_one_finished_job_index_does_not_hide_another_that_failed() -> None:
    failed = _failed("job-0", _ago(minutes=5), owner="u1")
    done = _pod("job-1", "Succeeded", {"conditions": [], "container_statuses": []}, owner="u1")
    for pod, index in ((failed, "0"), (done, "1")):
        pod["metadata"]["annotations"] = {"batch.kubernetes.io/job-completion-index": index}
    assert _summary(_collect(failed, done)) == [(SignalKind.CONTAINER_UNAVAILABLE, "app")]

"""Namespace-wide rollout history (the changes an MCP agent asks about)."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Optional
from unittest.mock import MagicMock

from signalpilot.collectors.deploy import Rollout, list_rollouts
from tests.unit.conftest_k8s import ns


def rs(
    deployment: str, revision: int, created: str, image: str, *,
    replicas: int = 1, cause: Optional[str] = None, history: Optional[str] = None,
) -> Any:
    annotations: dict[str, str] = {"deployment.kubernetes.io/revision": str(revision)}
    if cause is not None:
        annotations["kubernetes.io/change-cause"] = cause
    if history is not None:
        annotations["deployment.kubernetes.io/revision-history"] = history
    return ns({
        "metadata": {
            "name": f"{deployment}-{revision}abc",
            "creation_timestamp": created,
            "annotations": annotations,
            "owner_references": [{"kind": "Deployment", "name": deployment}],
        },
        "spec": {
            "replicas": replicas,
            "template": {"spec": {"containers": [{"name": "app", "image": image}]}},
        },
    })


def apps_with(*replica_sets: Any) -> MagicMock:
    apps = MagicMock()
    apps.list_namespaced_replica_set.return_value = SimpleNamespace(items=list(replica_sets))
    return apps


SINCE = datetime(2026, 12, 22, 9, 0, tzinfo=timezone.utc)
UNTIL = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def test_rollouts_inside_the_range_are_listed_oldest_first_with_the_image_change() -> None:
    apps = apps_with(
        rs("api", 1, "2026-12-21T08:00:00Z", "shop/api:1.0", replicas=0),
        rs("api", 2, "2026-12-22T10:00:00Z", "shop/api:1.1", replicas=0, cause="kubectl set image"),
        rs("api", 3, "2026-12-22T11:00:00Z", "shop/api:1.2", replicas=3),
        rs("web", 1, "2026-12-22T09:30:00Z", "shop/web:2.0", replicas=2),
    )
    rollouts = list_rollouts("shop", SINCE, UNTIL, apps_api=apps)
    assert [(r.deployment, r.revision) for r in rollouts] == [("web", "1"), ("api", "2"), ("api", "3")]
    api2 = rollouts[1]
    assert api2 == Rollout(
        deployment="api", revision="2", ts=datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc),
        images={"app": "shop/api:1.1"}, previous_images={"app": "shop/api:1.0"},
        replicas=0, current=False, reused=False, change_cause="kubectl set image",
    )
    assert rollouts[2].current and rollouts[0].previous_images == {}
    apps.list_namespaced_replica_set.assert_called_once_with(namespace="shop")


def test_rollouts_outside_the_range_are_left_out() -> None:
    apps = apps_with(rs("api", 1, "2026-12-22T08:59:59Z", "a:1"), rs("api", 2, "2026-12-22T12:00:01Z", "a:2"))
    assert list_rollouts("shop", SINCE, UNTIL, apps_api=apps) == []


def test_a_reused_revision_is_flagged_because_its_creation_time_predates_the_rollback() -> None:
    apps = apps_with(
        rs("api", 2, "2026-12-22T10:00:00Z", "a:2", replicas=0),
        rs("api", 3, "2026-12-22T10:30:00Z", "a:1", replicas=1, history="1"),
    )
    rollouts = list_rollouts("shop", SINCE, UNTIL, apps_api=apps)
    assert rollouts[-1].reused and rollouts[-1].revision == "3"


def test_replica_sets_without_a_deployment_owner_are_ignored() -> None:
    orphan = rs("api", 1, "2026-12-22T10:00:00Z", "a:1")
    orphan.metadata.owner_references = None
    assert list_rollouts("shop", SINCE, UNTIL, apps_api=apps_with(orphan)) == []


def test_a_rollback_to_an_old_template_is_dated_by_the_deployment_progress() -> None:
    apps = apps_with(
        rs("api", 2, "2026-12-21T10:00:00Z", "a:2", replicas=0),
        rs("api", 3, "2026-12-20T10:00:00Z", "a:1", replicas=1, history="1"),
    )
    apps.list_namespaced_deployment.return_value = SimpleNamespace(items=[ns({
        "metadata": {"name": "api"},
        "status": {"conditions": [
            {"type": "Available", "last_update_time": "2026-12-22T09:10:00Z"},
            {"type": "Progressing", "last_update_time": "2026-12-22T11:30:00Z"},
        ]},
    })])
    rollouts = list_rollouts("shop", SINCE, UNTIL, apps_api=apps)
    assert [(r.revision, r.ts, r.reused, r.current) for r in rollouts] == [
        ("3", datetime(2026, 12, 22, 11, 30, tzinfo=timezone.utc), True, True)
    ]

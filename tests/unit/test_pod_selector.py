"""Unit tests for PodSelector resolution."""

from __future__ import annotations

from unittest.mock import MagicMock

from signalpilot.kubernetes.pod_selector import PodSelector, resolve_pod_selector


def _deployment(labels: dict[str, str]) -> MagicMock:
    dep = MagicMock()
    dep.metadata.name = "api-server"
    dep.spec.selector.match_labels = labels
    return dep


class TestPodSelector:
    def test_label_selector_from_deployment_spec(self) -> None:
        apps = MagicMock()
        apps.read_namespaced_deployment.return_value = _deployment(
            {"app.kubernetes.io/name": "api-server", "app.kubernetes.io/version": "v1"}
        )
        core = MagicMock()
        pod = MagicMock()
        pod.metadata.name = "api-server-7d9d4b8b5c-abc12"
        core.list_namespaced_pod.return_value.items = [pod]

        selector = resolve_pod_selector("default", "api-server", apps_api=apps, core_api=core)
        assert "app.kubernetes.io/name=api-server" in selector.label_selector
        assert "api-server-7d9d4b8b5c-abc12" in selector.pod_names

    def test_fallback_app_label_when_deployment_missing(self) -> None:
        apps = MagicMock()
        apps.read_namespaced_deployment.side_effect = Exception("not found")
        core = MagicMock()
        core.list_namespaced_pod.return_value.items = []

        selector = resolve_pod_selector("default", "my-app", apps_api=apps, core_api=core)
        assert selector.label_selector == "app=my-app"

    def test_matches_pod_event(self) -> None:
        sel = PodSelector(
            namespace="default",
            deployment="api-server",
            pod_names=("api-server-7d9d4b8b5c-abc12",),
        )
        assert sel.matches_involved_object("Pod", "api-server-7d9d4b8b5c-abc12")
        assert not sel.matches_involved_object("Pod", "other-pod")

    def test_matches_deployment_event(self) -> None:
        sel = PodSelector(namespace="default", deployment="api-server", pod_names=())
        assert sel.matches_involved_object("Deployment", "api-server")
        assert not sel.matches_involved_object("Deployment", "other")

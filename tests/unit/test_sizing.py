from unittest.mock import MagicMock, patch

from signalpilot.analysis.sizing import _fmt_cpu, _fmt_mem, scan_namespace_sizing
from signalpilot.models import Severity


def test_fmt_cpu_millicores():
    assert _fmt_cpu(150) == "150m"


def test_fmt_mem_mib():
    assert _fmt_mem(128 * 1024**2) == "128Mi"


@patch("signalpilot.analysis.sizing.client")
@patch("signalpilot.analysis.sizing._load_kube_config")
def test_scan_returns_recommendations(mock_load, mock_client):
    apps_api = MagicMock()
    core_api = MagicMock()
    custom_api = MagicMock()
    mock_client.AppsV1Api.return_value = apps_api
    mock_client.CoreV1Api.return_value = core_api
    mock_client.CustomObjectsApi.return_value = custom_api

    dep = MagicMock()
    dep.metadata.name = "api"
    container = MagicMock()
    container.name = "app"
    container.resources.requests = {"cpu": "100m", "memory": "128Mi"}
    container.resources.limits = {"cpu": "200m", "memory": "256Mi"}
    dep.spec.template.spec.containers = [container]
    apps_api.list_namespaced_deployment.return_value.items = [dep]

    pod = MagicMock()
    pod.metadata.name = "api-abc"
    pod.metadata.labels = {"app": "api"}
    pod.metadata.owner_references = []
    core_api.list_namespaced_pod.return_value.items = [pod]

    custom_api.list_namespaced_custom_object.return_value = {
        "items": [
            {
                "metadata": {"name": "api-abc"},
                "containers": [{"name": "app", "usage": {"cpu": "180m", "memory": "240Mi"}}],
            }
        ]
    }

    report = scan_namespace_sizing("prod")
    assert report.namespace == "prod"
    assert len(report.recommendations) == 1
    rec = report.recommendations[0]
    assert rec.deployment == "api"
    assert rec.urgency in (Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM)
    assert "kubectl set resources" in rec.kubectl_patch


@patch("signalpilot.analysis.sizing.client")
@patch("signalpilot.analysis.sizing._load_kube_config")
def test_scan_handles_k8s_canonical_cpu_limit(mock_load, mock_client):
    """Regression: cpu limit '1k' (canonical 1000 cores) must not crash sizing scan."""
    apps_api = MagicMock()
    core_api = MagicMock()
    custom_api = MagicMock()
    mock_client.AppsV1Api.return_value = apps_api
    mock_client.CoreV1Api.return_value = core_api
    mock_client.CustomObjectsApi.return_value = custom_api

    dep = MagicMock()
    dep.metadata.name = "sp-test-unschedulable"
    container = MagicMock()
    container.name = "app"
    container.resources.requests = {"cpu": "999", "memory": "999Gi"}
    container.resources.limits = {"cpu": "1k", "memory": "1000Gi"}
    dep.spec.template.spec.containers = [container]
    apps_api.list_namespaced_deployment.return_value.items = [dep]
    core_api.list_namespaced_pod.return_value.items = []
    custom_api.list_namespaced_custom_object.return_value = {"items": []}

    report = scan_namespace_sizing("signalpilot-test")
    assert len(report.recommendations) == 1
    assert report.recommendations[0].deployment == "sp-test-unschedulable"

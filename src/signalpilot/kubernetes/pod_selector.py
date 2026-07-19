"""Resolve deployment workloads to pod label selectors and names."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from kubernetes import client


def _labels_to_selector(labels: dict[str, str]) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(labels.items()))


@dataclass(frozen=True)
class PodSelector:
    namespace: str
    deployment: Optional[str] = None
    label_selector: Optional[str] = None
    pod_names: tuple[str, ...] = ()

    def matches_involved_object(self, kind: str, name: str) -> bool:
        if not self.deployment:
            return True
        if kind == "Deployment" and name == self.deployment:
            return True
        if kind == "Pod" and self.pod_names:
            return name in self.pod_names
        if kind == "ReplicaSet" and self.deployment:
            return name.startswith(f"{self.deployment}-")
        return False


def resolve_pod_selector(
    namespace: str,
    deployment: Optional[str],
    *,
    apps_api: Optional[client.AppsV1Api] = None,
    core_api: Optional[client.CoreV1Api] = None,
    settings=None,
) -> PodSelector:
    """Resolve a deployment to its label selector and current pod names."""
    if not deployment:
        return PodSelector(namespace=namespace)

    label_selector: Optional[str] = None
    pod_names: tuple[str, ...] = ()

    if apps_api is None or core_api is None:
        from signalpilot.collectors.kube_api import _load_kube_config

        _load_kube_config(settings)
        if apps_api is None:
            apps_api = client.AppsV1Api()
        if core_api is None:
            core_api = client.CoreV1Api()

    try:
        dep = apps_api.read_namespaced_deployment(deployment, namespace)
        match_labels = dep.spec.selector.match_labels or {}
        if match_labels:
            label_selector = _labels_to_selector(match_labels)
    except Exception:
        label_selector = f"app={deployment}"

    if label_selector:
        try:
            pods = core_api.list_namespaced_pod(
                namespace=namespace,
                label_selector=label_selector,
            )
            pod_names = tuple(p.metadata.name for p in pods.items if p.metadata and p.metadata.name)
        except Exception:
            pod_names = ()

    return PodSelector(
        namespace=namespace,
        deployment=deployment,
        label_selector=label_selector,
        pod_names=pod_names,
    )

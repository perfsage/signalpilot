"""Cluster resource sizing recommendations for a namespace."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from kubernetes import client
from kubernetes.client.exceptions import ApiException

from signalpilot.collectors.kube_api import _load_kube_config
from signalpilot.collectors.metrics_server import _parse_cpu, _parse_memory
from signalpilot.config import get_settings
from signalpilot.models import Severity


def _fmt_cpu(mc: float) -> str:
    """Format millicores as a Kubernetes quantity."""
    if mc < 1000:
        return f"{int(max(mc, 10))}m"
    cores = mc / 1000
    if cores == int(cores):
        return str(int(cores))
    return f"{cores:.2f}".rstrip("0").rstrip(".")


def _fmt_mem(b: float) -> str:
    """Format bytes as Mi/Gi."""
    mib = b / (1024**2)
    if mib >= 1024:
        gi = mib / 1024
        return f"{gi:.1f}Gi".replace(".0Gi", "Gi")
    return f"{int(max(mib, 1))}Mi"


def _headroom(value: float, factor: float, floor: float) -> float:
    return max(value * factor, floor)


@dataclass
class ContainerSizing:
    """Sizing recommendation for one container in a deployment."""

    deployment: str
    container: str
    cpu_usage_mc: float
    mem_usage_bytes: float
    cpu_request: Optional[str]
    cpu_limit: Optional[str]
    mem_request: Optional[str]
    mem_limit: Optional[str]
    recommended_cpu_request: str
    recommended_cpu_limit: str
    recommended_mem_request: str
    recommended_mem_limit: str
    cpu_saturation_pct: Optional[float]
    mem_saturation_pct: Optional[float]
    urgency: Severity
    rationale: str
    kubectl_patch: str = ""


@dataclass
class NamespaceSizingReport:
    """Aggregate sizing scan for a namespace."""

    namespace: str
    ts: datetime
    recommendations: list[ContainerSizing] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metrics_available: bool = True

    @property
    def critical_count(self) -> int:
        return sum(1 for r in self.recommendations if r.urgency == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for r in self.recommendations if r.urgency == Severity.HIGH)


def _urgency(cpu_sat: Optional[float], mem_sat: Optional[float]) -> Severity:
    peak = max(cpu_sat or 0, mem_sat or 0)
    if peak >= 0.95:
        return Severity.CRITICAL
    if peak >= 0.80:
        return Severity.HIGH
    if peak >= 0.60:
        return Severity.MEDIUM
    if peak >= 0.40:
        return Severity.LOW
    return Severity.INFO


def scan_namespace_sizing(namespace: str) -> NamespaceSizingReport:
    """
    Scan pod metrics and deployment specs; recommend CPU/memory requests & limits.

    Uses current metrics-server usage with headroom: request ≈ usage×1.3, limit ≈ usage×1.8.
    """
    settings = get_settings()
    _load_kube_config(settings)
    custom_api = client.CustomObjectsApi()
    apps_api = client.AppsV1Api()
    core_api = client.CoreV1Api()
    now = datetime.now(timezone.utc)
    report = NamespaceSizingReport(namespace=namespace, ts=now)

    # deployment -> container -> spec limits/requests
    dep_specs: dict[str, dict[str, dict[str, Optional[str]]]] = {}
    try:
        for dep in apps_api.list_namespaced_deployment(namespace).items:
            name = dep.metadata.name
            dep_specs[name] = {}
            containers = dep.spec.template.spec.containers if dep.spec and dep.spec.template else []
            for c in containers:
                res = c.resources
                dep_specs[name][c.name] = {
                    "cpu_request": (res.requests or {}).get("cpu") if res and res.requests else None,
                    "cpu_limit": (res.limits or {}).get("cpu") if res and res.limits else None,
                    "mem_request": (res.requests or {}).get("memory") if res and res.requests else None,
                    "mem_limit": (res.limits or {}).get("memory") if res and res.limits else None,
                }
    except ApiException as exc:
        report.warnings.append(f"Could not list deployments: {exc.reason}")
        return report

    # Aggregate usage by deployment+container (max across pods)
    usage: dict[tuple[str, str], tuple[float, float]] = {}
    try:
        metrics_resp = custom_api.list_namespaced_custom_object(
            group="metrics.k8s.io",
            version="v1beta1",
            namespace=namespace,
            plural="pods",
        )
    except ApiException as exc:
        report.metrics_available = False
        report.warnings.append(
            "Metrics-server unavailable — install metrics-server for usage-based recommendations."
        )
        if exc.reason:
            report.warnings.append(exc.reason)
        metrics_resp = {"items": []}
    except Exception as exc:
        report.metrics_available = False
        report.warnings.append(f"Metrics collection failed: {exc}")
        metrics_resp = {"items": []}

    pod_to_dep: dict[str, str] = {}
    try:
        for pod in core_api.list_namespaced_pod(namespace).items:
            labels = pod.metadata.labels or {}
            dep = labels.get("app") or labels.get("app.kubernetes.io/name")
            if not dep:
                for ref in pod.metadata.owner_references or []:
                    if ref.kind == "ReplicaSet":
                        dep = ref.name.rsplit("-", 1)[0] if "-" in ref.name else ref.name
                        break
            if dep:
                pod_to_dep[pod.metadata.name] = dep
    except Exception:
        pass

    for pod_metrics in metrics_resp.get("items", []):
        pod_name = pod_metrics["metadata"]["name"]
        dep = pod_to_dep.get(pod_name)
        if not dep:
            for candidate in dep_specs:
                if pod_name.startswith(candidate):
                    dep = candidate
                    break
        if not dep or dep not in dep_specs:
            continue
        for container in pod_metrics.get("containers", []):
            cname = container["name"]
            u = container.get("usage", {})
            cpu_mc = _parse_cpu(u["cpu"]) if "cpu" in u else 0.0
            mem_b = _parse_memory(u["memory"]) if "memory" in u else 0.0
            key = (dep, cname)
            prev = usage.get(key, (0.0, 0.0))
            usage[key] = (max(prev[0], cpu_mc), max(prev[1], mem_b))

    for dep, containers in dep_specs.items():
        for cname, spec in containers.items():
            cpu_mc, mem_b = usage.get((dep, cname), (0.0, 0.0))
            if cpu_mc <= 0 and mem_b <= 0 and not report.metrics_available:
                continue

            cpu_req_mc = _parse_cpu(spec["cpu_request"]) if spec["cpu_request"] else None
            mem_req_b = _parse_memory(spec["mem_request"]) if spec["mem_request"] else None
            cpu_lim_mc = _parse_cpu(spec["cpu_limit"]) if spec["cpu_limit"] else None
            mem_lim_b = _parse_memory(spec["mem_limit"]) if spec["mem_limit"] else None

            cpu_sat = (cpu_mc / cpu_lim_mc * 100) if cpu_lim_mc and cpu_lim_mc > 0 else None
            mem_sat = (mem_b / mem_lim_b * 100) if mem_lim_b and mem_lim_b > 0 else None

            rec_cpu_req = _fmt_cpu(_headroom(cpu_mc or 50, 1.3, 10))
            rec_cpu_lim = _fmt_cpu(_headroom(cpu_mc or 50, 1.8, 20))
            rec_mem_req = _fmt_mem(_headroom(mem_b or 32 * 1024**2, 1.3, 32 * 1024**2))
            rec_mem_lim = _fmt_mem(_headroom(mem_b or 32 * 1024**2, 1.8, 64 * 1024**2))

            urgency = _urgency(
                cpu_sat / 100 if cpu_sat is not None else None,
                mem_sat / 100 if mem_sat is not None else None,
            )

            parts: list[str] = []
            if mem_sat is not None and mem_sat >= 80:
                parts.append(f"memory at {mem_sat:.0f}% of limit")
            if cpu_sat is not None and cpu_sat >= 80:
                parts.append(f"CPU at {cpu_sat:.0f}% of limit")
            if not parts:
                if cpu_mc or mem_b:
                    parts.append("usage within safe range — minor headroom adjustment suggested")
                else:
                    parts.append("no recent usage data — defaults based on minimum safe values")

            patch = (
                f"kubectl set resources deployment/{dep} -n {namespace} "
                f"-c {cname} "
                f"--requests=cpu={rec_cpu_req},memory={rec_mem_req} "
                f"--limits=cpu={rec_cpu_lim},memory={rec_mem_lim}"
            )

            report.recommendations.append(
                ContainerSizing(
                    deployment=dep,
                    container=cname,
                    cpu_usage_mc=cpu_mc,
                    mem_usage_bytes=mem_b,
                    cpu_request=spec["cpu_request"],
                    cpu_limit=spec["cpu_limit"],
                    mem_request=spec["mem_request"],
                    mem_limit=spec["mem_limit"],
                    recommended_cpu_request=rec_cpu_req,
                    recommended_cpu_limit=rec_cpu_lim,
                    recommended_mem_request=rec_mem_req,
                    recommended_mem_limit=rec_mem_lim,
                    cpu_saturation_pct=cpu_sat,
                    mem_saturation_pct=mem_sat,
                    urgency=urgency,
                    rationale="; ".join(parts),
                    kubectl_patch=patch,
                )
            )

    report.recommendations.sort(
        key=lambda r: (
            0 if r.urgency == Severity.CRITICAL else 1 if r.urgency == Severity.HIGH else 2,
            -(r.mem_saturation_pct or 0),
        )
    )
    return report

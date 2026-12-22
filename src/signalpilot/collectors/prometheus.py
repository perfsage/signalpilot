"""
Prometheus adapter for PerfSage SignalPilot.

Auto-detects Prometheus by trying SIGNALPILOT_PROMETHEUS_URL env var,
then common cluster addresses (prometheus-operated:9090, prometheus:9090,
kube-prometheus-stack-prometheus:9090, etc.).

Collects:
- HTTP 5xx error ratio per pod (http_requests_total / requests_total, if present)
- Latency p95/p99 (histogram_quantile)
- CPU throttle ratio (throttled CFS periods / all CFS periods)
- Memory working set (container_memory_working_set_bytes)

``collect`` runs instant queries by default. With ``since_ts`` and ``until_ts`` it
runs range queries and returns one signal per sample point.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from urllib.parse import unquote, urlsplit, urlunsplit

import httpx

from signalpilot.analysis.window import choose_step, rate_range_s
from signalpilot.collectors.base import BaseCollector
from signalpilot.config import get_settings
from signalpilot.models import Severity, Signal, SignalKind, SignalSource, Target

COMMON_PROMETHEUS_URLS = [
    "http://prometheus-operated:9090",
    "http://prometheus:9090",
    "http://prometheus-server:9090",
    "http://kube-prometheus-stack-prometheus:9090",
    "http://monitoring-prometheus:9090",
]

REDACTED_URL = "<URL redacted: contains '@' outside the host; percent-encode credentials>"

Point = tuple[dict[str, str], datetime, float]
Fetch = Callable[[str], list[Point]]


class PrometheusQueryError(RuntimeError):
    """A Prometheus HTTP API call failed."""


def _selector(namespace: str, deployment: Optional[str]) -> str:
    selector = f'namespace="{namespace}"'
    if deployment:
        selector += f', pod=~"{deployment}-.*"'
    return selector


def split_userinfo(url: str) -> tuple[str, Optional[tuple[str, str]]]:
    """Split credentials off *url*: (URL safe to show and request, basic-auth pair or None).

    An unencoded ``/``, ``?`` or ``#`` in a password ends the netloc early, leaving the rest
    of the secret and its ``@`` in the path, query or fragment. So an ``@`` outside the netloc
    makes the whole URL ``REDACTED_URL``, with one exception: the netloc is a valid
    ``host[:port]``, a ``/`` path follows it, and every such ``@`` comes after the ``?``.
    """
    if url == REDACTED_URL:
        return url, None
    url = url.strip()
    schemeless = "://" not in url
    try:
        parts = urlsplit(f"//{url}" if schemeless else url)
        parts.port  # raises ValueError for a netloc that is not host[:port]
    except ValueError:
        return (REDACTED_URL if "@" in url else url), None
    after_netloc = url.split("://", 1)[-1][len(parts.netloc):]
    query_only = (
        after_netloc.startswith("/")
        and "?" in after_netloc
        and "@" not in after_netloc.split("?", 1)[0]
        and bool(parts.hostname)
    )
    if "@" in after_netloc and not query_only:
        return REDACTED_URL, None
    userinfo, at, host = parts.netloc.rpartition("@")
    if not at:
        return url, None
    username, _, password = userinfo.partition(":")
    clean = urlunsplit(parts._replace(netloc=host))
    return clean[2:] if schemeless else clean, (unquote(username), unquote(password))


def validate_prometheus_url(url: str) -> None:
    """Refuse to save a URL whose credentials cannot be told apart from the rest of it."""
    if split_userinfo(url)[0] == REDACTED_URL:
        raise ValueError(
            "Cannot save the Prometheus URL: it has '@' outside the host, so credentials cannot "
            "be separated from it. To fix it, percent-encode special characters in the password "
            "(for example '/' as %2F, '?' as %3F, '#' as %23)."
        )


def _error_ratio_queries(selector: str, rate_range: str) -> list[str]:
    queries: list[str] = []
    for counter in ("http_requests_total", "requests_total"):
        total = f"sum by (pod) (rate({counter}{{{selector}}}[{rate_range}]))"
        errors = f'sum by (pod) (rate({counter}{{status=~"5..",{selector}}}[{rate_range}]))'
        # A pod that never returned a 5xx has no error series; "or 0 * total" makes it 0.
        queries.append(f"({errors} or 0 * {total}) / {total}")
    return queries


def _latency_queries(quantile: str, selector: str, rate_range: str) -> list[str]:
    return [
        f"histogram_quantile({quantile}, sum by (le, pod) (rate({bucket}{{{selector}}}[{rate_range}])))"
        for bucket in ("http_request_duration_seconds_bucket", "request_duration_seconds_bucket")
    ]


def _workload_name(metric: dict[str, str], deployment: Optional[str]) -> str:
    """The queried deployment, else the one implied by the series' labels."""
    return (
        deployment
        or metric.get("deployment")
        or metric.get("pod", "").rsplit("-", 2)[0]
        or "unknown"
    )


def _points(results: list[dict[str, Any]], *, ranged: bool) -> list[Point]:
    """Flatten instant or range results into (labels, sample time, value), skipping NaN/Inf."""
    points: list[Point] = []
    for series in results:
        metric = series.get("metric", {})
        samples = series.get("values", []) if ranged else [series.get("value")]
        for sample in samples:
            if not sample:
                continue
            value = float(sample[1])
            if math.isnan(value) or math.isinf(value):
                continue
            points.append((metric, datetime.fromtimestamp(float(sample[0]), tz=timezone.utc), value))
    return points


class PrometheusCollector(BaseCollector):
    """Collect enriched metrics from Prometheus."""

    name = "prometheus"

    def __init__(self, settings=None):
        self._settings = settings or get_settings()
        self._base_url: Optional[str] = None
        self.tried_urls: list[str] = []
        self.unavailable_reason: Optional[str] = None
        self.notes: list[str] = []
        url = self._settings.prometheus_url
        # Credentials travel as basic auth so that no URL we report or log contains them.
        self._configured_url, self._auth = split_userinfo(url) if url else (None, None)

    @property
    def configured_url(self) -> Optional[str]:
        """The operator's Prometheus URL; when set, no other address is tried."""
        return self._configured_url.rstrip("/") if self._configured_url else None

    def _auth_kwargs(self) -> dict[str, tuple[str, str]]:
        return {"auth": self._auth} if self._auth else {}

    def is_available(self) -> bool:
        """Check if Prometheus is reachable. Cache the URL, or record why it is not."""
        configured = self.configured_url
        self.tried_urls = [configured] if configured else list(COMMON_PROMETHEUS_URLS)
        timeout = self._settings.prometheus_timeout_s if configured else 3.0
        reason = ""

        for url in self.tried_urls:
            if url == REDACTED_URL:
                reason = "ambiguous URL; percent-encode special characters in the password"
                continue
            try:
                r = httpx.get(
                    f"{url}/api/v1/query", params={"query": "up"}, timeout=timeout,
                    **self._auth_kwargs(),
                )
            except Exception as exc:
                reason = f"{type(exc).__name__}: {exc}"
                continue
            if r.status_code == 200:
                self._base_url = url
                self.unavailable_reason = None
                return True
            reason = f"HTTP {r.status_code}"
        if configured:
            self.unavailable_reason = (
                f"configured Prometheus is unavailable: url={configured} reason={reason}"
            )
        return False

    def collect(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        until_ts: Optional[float] = None,
        **kwargs,
    ) -> list[Signal]:
        if not self._base_url and not self.is_available():
            if self.unavailable_reason:
                raise PrometheusQueryError(self.unavailable_reason)
            return []

        self.notes = []
        ranged = since_ts is not None and until_ts is not None
        if since_ts is not None and until_ts is not None:
            range_start, range_end = since_ts, until_ts
            step_s = choose_step(
                datetime.fromtimestamp(range_start, tz=timezone.utc),
                datetime.fromtimestamp(range_end, tz=timezone.utc),
            )
            rate_range = f"{rate_range_s(step_s)}s"

            def fetch(promql: str) -> list[Point]:
                return _points(self.query_range(promql, range_start, range_end, step_s), ranged=True)
        else:
            rate_range = "5m"

            def fetch(promql: str) -> list[Point]:
                return _points(self.query(promql), ranged=False)

        # Range mode keeps every sample so a rise from zero has a baseline to compare with.
        floor = 0.0 if ranged else 0.01

        signals: list[Signal] = []
        signals.extend(self._collect_cpu_throttle(namespace, deployment, fetch, rate_range, floor))
        signals.extend(self._collect_mem_working_set(namespace, deployment, fetch))
        signals.extend(self._collect_error_rate(namespace, deployment, fetch, rate_range, floor, until_ts))
        signals.extend(self._collect_latency(namespace, deployment, fetch, rate_range, ranged, until_ts))
        return signals

    def query(self, promql: str, at_ts: Optional[float] = None) -> list[dict[str, Any]]:
        """Execute a PromQL instant query (at *at_ts*, default now) and return ``data.result``."""
        params = {"query": promql}
        if at_ts is not None:
            params["time"] = f"{at_ts:.3f}"
        return self._get("/api/v1/query", params)

    def query_range(
        self, promql: str, start_ts: float, end_ts: float, step_s: int
    ) -> list[dict[str, Any]]:
        """Execute a PromQL range query and return ``data.result``."""
        return self._get(
            "/api/v1/query_range",
            {"query": promql, "start": f"{start_ts:.3f}", "end": f"{end_ts:.3f}", "step": f"{step_s}s"},
        )

    def _get(self, path: str, params: dict[str, str]) -> list[dict[str, Any]]:
        url = f"{self._base_url}{path}"
        promql = params["query"]
        try:
            response = httpx.get(
                url, params=params, timeout=self._settings.prometheus_timeout_s,
                **self._auth_kwargs(),
            )
        except httpx.HTTPError as exc:
            raise PrometheusQueryError(
                f"Prometheus request failed: url={url} query={promql!r} error={exc}"
            ) from exc
        if response.status_code != 200:
            raise PrometheusQueryError(
                f"Prometheus returned HTTP {response.status_code}: url={url} query={promql!r} "
                f"body={response.text[:200]!r}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise PrometheusQueryError(
                f"Prometheus returned a non-JSON body: url={url} query={promql!r} "
                f"body={response.text[:200]!r}"
            ) from exc
        if payload.get("status") != "success":
            raise PrometheusQueryError(
                f"Prometheus query failed: url={url} query={promql!r} "
                f"errorType={payload.get('errorType')} error={payload.get('error')}"
            )
        data = payload.get("data")
        if not isinstance(data, dict) or "result" not in data:
            raise PrometheusQueryError(
                f"Prometheus response has no data.result: url={url} query={promql!r}"
            )
        result: list[dict[str, Any]] = data["result"]
        return result

    def _collect_cpu_throttle(
        self, namespace: str, deployment: Optional[str], fetch: Fetch, rate_range: str, floor: float
    ) -> list[Signal]:
        selector = _selector(namespace, deployment)
        promql = (
            f"rate(container_cpu_cfs_throttled_periods_total{{{selector}}}[{rate_range}]) / "
            f"rate(container_cpu_cfs_periods_total{{{selector}}}[{rate_range}])"
        )
        signals: list[Signal] = []
        for metric, ts, value in fetch(promql):
            if value < floor:
                continue
            severity = Severity.HIGH if value > 0.3 else Severity.MEDIUM if value > 0.1 else Severity.INFO
            signals.append(Signal(
                ts=ts,
                source=SignalSource.PROMETHEUS,
                kind=SignalKind.CPU_THROTTLED,
                severity=severity,
                target=Target(
                    kind="Pod", namespace=namespace,
                    name=metric.get("pod", "unknown"),
                    container=metric.get("container"),
                ),
                value=value,
                message=f"CPU throttle ratio: {value:.1%}",
            ))
        return signals

    def _collect_mem_working_set(
        self, namespace: str, deployment: Optional[str], fetch: Fetch
    ) -> list[Signal]:
        selector = _selector(namespace, deployment)
        signals: list[Signal] = []
        for metric, ts, value in fetch(f"container_memory_working_set_bytes{{{selector}}}"):
            if not metric.get("container"):
                continue
            signals.append(Signal(
                ts=ts,
                source=SignalSource.PROMETHEUS,
                kind=SignalKind.MEM_WORKING_SET,
                severity=Severity.INFO,
                target=Target(
                    kind="Pod", namespace=namespace,
                    name=metric.get("pod", "unknown"),
                    container=metric.get("container"),
                ),
                value=value,
                message=f"Memory working set: {value / (1024**2):.1f}MB",
            ))
        return signals

    def _collect_error_rate(
        self, namespace: str, deployment: Optional[str], fetch: Fetch, rate_range: str, floor: float,
        at_ts: Optional[float],
    ) -> list[Signal]:
        """HTTP 5xx ratio per pod, if application request counters exist."""
        queries = _error_ratio_queries(_selector(namespace, deployment), rate_range)
        signals: list[Signal] = []
        scoped_series = False
        for promql in queries:
            points = fetch(promql)
            scoped_series = scoped_series or bool(points)
            for metric, ts, value in points:
                if value < floor:
                    continue
                severity = (
                    Severity.CRITICAL if value > 0.5
                    else Severity.HIGH if value > 0.1
                    else Severity.MEDIUM if value >= 0.01
                    else Severity.INFO
                )
                signals.append(Signal(
                    ts=ts,
                    source=SignalSource.PROMETHEUS,
                    kind=SignalKind.ERROR_RATE,
                    severity=severity,
                    target=Target(
                        kind="Deployment", namespace=namespace,
                        name=_workload_name(metric, deployment),
                    ),
                    value=value,
                    message=f"HTTP error rate: {value:.1%}",
                ))
            if signals:
                break
        if deployment and not scoped_series:
            self._note_missing_pod_label(
                "error rate", namespace, ("http_requests_total", "requests_total"), at_ts
            )
        return signals

    def _collect_latency(
        self, namespace: str, deployment: Optional[str], fetch: Fetch, rate_range: str, ranged: bool,
        at_ts: Optional[float],
    ) -> list[Signal]:
        """p95/p99 latency from request duration histograms, if they exist."""
        selector = _selector(namespace, deployment)
        signals: list[Signal] = []
        scoped_series = False
        for quantile, kind in (("0.95", SignalKind.LATENCY_P95), ("0.99", SignalKind.LATENCY_P99)):
            label = "95" if quantile == "0.95" else "99"
            for promql in _latency_queries(quantile, selector, rate_range):
                found: list[Signal] = []
                points = fetch(promql)
                scoped_series = scoped_series or bool(points)
                for metric, ts, value in points:
                    if value <= 0 and not ranged:
                        continue
                    severity = Severity.HIGH if value > 1.0 else Severity.MEDIUM if value > 0.5 else Severity.INFO
                    found.append(Signal(
                        ts=ts,
                        source=SignalSource.PROMETHEUS,
                        kind=kind,
                        severity=severity,
                        target=Target(
                            kind="Deployment", namespace=namespace,
                            name=_workload_name(metric, deployment),
                        ),
                        value=value,
                        message=f"Latency p{label}: {value * 1000:.0f}ms",
                    ))
                if found:
                    signals.extend(found)
                    break
        if deployment and not scoped_series:
            self._note_missing_pod_label(
                "latency", namespace,
                ("http_request_duration_seconds_bucket", "request_duration_seconds_bucket"), at_ts,
            )
        return signals

    def _note_missing_pod_label(
        self,
        family: str,
        namespace: str,
        metric_names: tuple[str, ...],
        at_ts: Optional[float],
    ) -> None:
        """Note when the namespace has these metrics without a ``pod`` label.

        This is only a diagnostic: a failing query is noted and never fails the collection.
        """
        for metric in metric_names:
            try:
                found = self.query(f'count({metric}{{namespace="{namespace}",pod=""}})', at_ts)
            except PrometheusQueryError as exc:
                self.notes.append(f"{family}: could not check for unlabelled metrics: {exc}")
                return
            if found:
                self.notes.append(
                    f"{family}: the namespace has {metric} series without a 'pod' label that "
                    "cannot be attributed to any deployment, so they are not included"
                )
                return

"""Container log collector via the Kubernetes pod log API, with secret redaction."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from kubernetes import client
from kubernetes.client.exceptions import ApiException

from signalpilot.analysis.window import TimeWindow
from signalpilot.collectors.base import BaseCollector
from signalpilot.collectors.kube_api import _load_kube_config
from signalpilot.kubernetes.pod_selector import PodSelector, resolve_pod_selector
from signalpilot.models import (
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)

_ERROR_RE = re.compile(
    r"(?i)(error|exception|fatal|critical|panic|traceback)"
)
# Log API answers that only mean "this container has no logs to give": 400 waiting to start /
# no previous instance, 404 pod or container gone.
_NO_LOGS_STATUSES = frozenset({400, 404})

_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization:\s*\w+\s+)[^\s\r\n]+"
)
_SECRET_KV_RE = re.compile(
    # key=value, key: value and JSON / quoted forms ("password": "...", escaped \"password\":\"...\")
    r"(?i)((?:\\?[\"'])?(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)(?:\\?[\"'])?)"
    r"(\s*[=:]\s*|\s+)"
    # Kubernetes names a missing Secret as `secret "<name>" not found`; the name is not the secret
    r"(?!(?<=(?-i:\bsecret) )(?-i:\"[a-z0-9.-]+\" not found))"
    r"(?:\\\"(?:[^\"\\\r\n]|\\[^\"\r\n])*\\\""  # \"value\" inside escaped JSON
    r"|\"(?:[^\"\\\r\n]|\\.)*\""  # "value"
    r"|'[^'\r\n]*'"  # 'value'
    r"|[^\s&\r\n]{6,})"  # bare value of at least 6 characters
)


def redact_secrets(log_text: str) -> str:
    """Remove sensitive values from a log string.

    Redacts:
    - ``Authorization: Bearer <TOKEN>`` style headers
    - ``password``, ``passwd``, ``pwd``, ``token``, ``secret``, ``api_key`` / ``api-key``,
      ``access_key`` values of at least 6 characters, as ``key=value``, ``key: value`` or
      quoted JSON (``"password": "value"``); longer keys ending in these words included
    """
    log_text = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", log_text)
    log_text = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", log_text)
    return log_text


def _make_insecure_api() -> client.CoreV1Api:
    """Create a CoreV1Api with SSL verification disabled.

    Used as a fallback when the kubelet's TLS certificate doesn't match
    the current node IP (common after Rancher Desktop network changes).
    """
    from kubernetes import config as kube_config

    cfg = client.Configuration()
    try:
        kube_config.load_kube_config(client_configuration=cfg)
    except Exception:
        try:
            kube_config.load_incluster_config()
        except Exception:
            pass
    cfg.verify_ssl = False
    cfg.ssl_ca_cert = None
    return client.CoreV1Api(api_client=client.ApiClient(configuration=cfg))


def _decode_log(raw) -> str:
    """Normalize kubernetes log API output to a plain str with real newlines.

    Some versions of the kubernetes Python client return:
    - A plain str  (ideal)
    - bytes        (decode directly)
    - A str that is the repr of a bytes literal: b"line1\\nline2"
    """
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str):
        return str(raw)
    # Detect b"..." repr strings produced by the K8s client on some backends
    stripped = raw.strip()
    if stripped.startswith(('b"', "b'")):
        try:
            import ast
            decoded = ast.literal_eval(stripped)
            if isinstance(decoded, bytes):
                return decoded.decode("utf-8", errors="replace")
        except Exception:
            pass
    return raw


def _read_pod_log_safe(
    api: client.CoreV1Api,
    insecure_api_ref: list,  # mutable singleton cache [api | None]
    pod_name: str,
    namespace: str,
    container_name: str,
    tail_lines: int,
    previous: bool = False,
    since_seconds: Optional[int] = None,
    timestamps: bool = False,
) -> str:
    """Read pod log, falling back to insecure API on x509 errors."""
    kwargs = dict(
        name=pod_name,
        namespace=namespace,
        container=container_name,
        tail_lines=tail_lines,
    )
    if previous:
        kwargs["previous"] = True
    if since_seconds is not None:
        kwargs["since_seconds"] = since_seconds
    if timestamps:
        kwargs["timestamps"] = True

    try:
        return _decode_log(api.read_namespaced_pod_log(**kwargs) or "")
    except Exception as exc:
        if "x509" not in str(exc) and "certificate" not in str(exc).lower():
            raise
    # x509/cert error — retry with insecure API (local cluster only)
    if not insecure_api_ref:
        insecure_api_ref.append(_make_insecure_api())
    insecure_api = insecure_api_ref[0]
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return _decode_log(insecure_api.read_namespaced_pod_log(**kwargs) or "")


def _describe(exc: Exception) -> str:
    """An API error as one line: status and server message, without headers or raw body."""
    if not isinstance(exc, ApiException):
        return str(exc)
    try:
        message = json.loads(exc.body)["message"]
    except (TypeError, ValueError, KeyError):
        message = exc.reason
    return f"HTTP {exc.status}: {message}"


def _is_unexpected(exc: Exception) -> bool:
    """Anything but an ordinary "no logs for this container" answer (e.g. 401, 403, 5xx)."""
    return not (isinstance(exc, ApiException) and exc.status in _NO_LOGS_STATUSES)


def _restart_count(pod: client.V1Pod, container_name: str) -> int:
    statuses = getattr(getattr(pod, "status", None), "container_statuses", None) or []
    return next((s.restart_count or 0 for s in statuses if s.name == container_name), 0)


def _reaches_back_to(lines: list[str], start: datetime, tail_lines: int) -> bool:
    """True if the tail cap was not hit, or the earliest timestamped line is at or before *start*."""
    if len(lines) < tail_lines:
        return True
    for line in lines:
        try:
            ts = datetime.fromisoformat(line.partition(" ")[0])
        except ValueError:
            continue
        return (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)) <= start
    return False


def _split_timestamped(
    lines: list[str], baseline: TimeWindow, window: TimeWindow
) -> tuple[list[str], list[str]]:
    """Split ``timestamps=True`` log lines into baseline and window lines.

    Lines without a parseable timestamp stay with the line before them.
    """
    before: list[str] = []
    during: list[str] = []
    bucket: Optional[list[str]] = None
    for line in lines:
        stamp, _, message = line.partition(" ")
        try:
            ts = datetime.fromisoformat(stamp)
        except ValueError:
            if bucket is not None:
                bucket.append(line)
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if baseline.start <= ts < baseline.end:
            bucket = before
        elif window.contains(ts):
            bucket = during
        else:
            bucket = None
        if bucket is not None:
            bucket.append(message)
    return before, during


@dataclass(frozen=True)
class WindowLogs:
    """Container logs for a window analysis, split at the window start."""

    baseline_text: str
    window_text: str
    signals: list[Signal]
    truncated: bool
    failures: list[str]
    degraded: bool = False
    # Window lines from containers whose logs do not reach back to the baseline start
    incomplete_window_text: str = ""
    # "pod/container" of every container whose logs were read
    containers: tuple[str, ...] = ()


class LogsCollector(BaseCollector):
    """Collects raw container logs and emits LOG_ERROR_RATE signals."""

    name = "logs"

    def __init__(self, settings=None, tail_lines: int = 5000) -> None:
        self._settings = settings
        self._tail_lines = tail_lines
        self._api: Optional[client.CoreV1Api] = None
        self._insecure_api: list = []  # lazy singleton for cert-fallback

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

    def _list_pods(
        self,
        namespace: str,
        deployment: Optional[str],
        pod_selector: Optional[PodSelector],
    ):
        api = self._get_api()
        selector = pod_selector or resolve_pod_selector(
            namespace, deployment, settings=self._settings
        )
        return api.list_namespaced_pod(
            namespace=namespace,
            label_selector=selector.label_selector,
        )

    def _fetch_pod_logs(
        self,
        namespace: str,
        deployment: Optional[str],
        pod_selector: Optional[PodSelector],
        *,
        include_previous: bool = True,
    ) -> list[tuple[str, str, str, str]]:
        """Fetch logs once per pod/container. Returns (pod, container, current, previous)."""
        api = self._get_api()
        try:
            pod_list = self._list_pods(namespace, deployment, pod_selector)
        except Exception:
            return []

        entries: list[tuple[str, str, str, str]] = []
        for pod in pod_list.items:
            pod_name = pod.metadata.name
            containers = (
                pod.spec.containers if (pod.spec and pod.spec.containers) else []
            )
            for container in containers:
                current_log = ""
                previous_log = ""
                try:
                    log = _read_pod_log_safe(
                        api,
                        self._insecure_api,
                        pod_name,
                        namespace,
                        container.name,
                        self._tail_lines,
                    )
                    if log:
                        current_log = redact_secrets(log)
                except Exception:
                    pass
                if include_previous:
                    try:
                        prev_log = _read_pod_log_safe(
                            api,
                            self._insecure_api,
                            pod_name,
                            namespace,
                            container.name,
                            self._tail_lines,
                            previous=True,
                        )
                        if prev_log:
                            previous_log = redact_secrets(prev_log)
                    except Exception:
                        pass
                if current_log or previous_log:
                    entries.append((pod_name, container.name, current_log, previous_log))
        return entries

    def _signal_for_log(
        self,
        pod_name: str,
        namespace: str,
        container_name: str,
        redacted: str,
        now: datetime,
    ) -> Signal:
        lines = redacted.splitlines()
        error_count = sum(1 for ln in lines if _ERROR_RE.search(ln))
        severity = (
            Severity.HIGH
            if error_count > 50
            else Severity.MEDIUM
            if error_count > 10
            else Severity.INFO
            if error_count > 0
            else Severity.INFO
        )
        snippet = redacted[:500] if len(redacted) > 500 else redacted
        target = Target(
            kind="Pod",
            namespace=namespace,
            name=pod_name,
            container=container_name,
        )
        return Signal(
            ts=now,
            source=SignalSource.LOGS,
            kind=SignalKind.LOG_ERROR_RATE,
            severity=severity,
            target=target,
            value=float(error_count),
            message=snippet,
        )

    def collect(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        pod_selector: Optional[PodSelector] = None,
        until_ts: Optional[float] = None,
    ) -> list[Signal]:
        now = datetime.now(timezone.utc)
        signals: list[Signal] = []
        for pod_name, container_name, current_log, _previous in self._fetch_pod_logs(
            namespace, deployment, pod_selector, include_previous=False
        ):
            if not current_log:
                continue
            signals.append(
                self._signal_for_log(pod_name, namespace, container_name, current_log, now)
            )
        return signals

    def collect_combined(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        pod_selector: Optional[PodSelector] = None,
    ) -> tuple[dict[str, str], list[Signal]]:
        """Single log fetch for pipeline: raw text + per-pod signals."""
        now = datetime.now(timezone.utc)
        current_parts: list[str] = []
        previous_parts: list[str] = []
        signals: list[Signal] = []
        max_bytes = (
            self._settings.max_total_log_bytes
            if self._settings
            else 10 * 1024 * 1024
        )
        total_bytes = 0

        def _append(parts: list[str], chunk: str) -> None:
            nonlocal total_bytes
            if total_bytes >= max_bytes:
                return
            allowed = max_bytes - total_bytes
            encoded = chunk.encode("utf-8", errors="replace")
            if len(encoded) > allowed:
                chunk = encoded[:allowed].decode("utf-8", errors="replace")
            parts.append(chunk)
            total_bytes += len(chunk.encode("utf-8", errors="replace"))

        for pod_name, container_name, current_log, previous_log in self._fetch_pod_logs(
            namespace, deployment, pod_selector
        ):
            if current_log:
                _append(current_parts, current_log)
                signals.append(
                    self._signal_for_log(
                        pod_name, namespace, container_name, current_log, now
                    )
                )
            if previous_log:
                _append(previous_parts, previous_log)

        return {
            "current": "\n".join(current_parts),
            "previous": "\n".join(previous_parts),
        }, signals

    def collect_window(
        self,
        namespace: str,
        deployment: Optional[str],
        pod_selector: Optional[PodSelector],
        baseline: TimeWindow,
        window: TimeWindow,
        now: datetime,
    ) -> WindowLogs:
        """Read logs since the baseline start and split them at the window start."""
        api = self._get_api()
        pod_list = self._list_pods(namespace, deployment, pod_selector)
        since_seconds = max(1, math.ceil((now - baseline.start).total_seconds()))
        baseline_parts: list[str] = []
        window_parts: list[str] = []
        incomplete_parts: list[str] = []
        signals: list[Signal] = []
        failures: list[str] = []
        truncated = False
        unexpected_failure = False
        attempted = unreadable = 0
        read: list[str] = []
        for pod in pod_list.items:
            pod_name = pod.metadata.name
            containers = pod.spec.containers if (pod.spec and pod.spec.containers) else []
            for container in containers:
                attempted += 1
                try:
                    raw = _read_pod_log_safe(
                        api,
                        self._insecure_api,
                        pod_name,
                        namespace,
                        container.name,
                        self._tail_lines,
                        since_seconds=since_seconds,
                        timestamps=True,
                    )
                except Exception as exc:
                    failures.append(f"{pod_name}/{container.name}: {_describe(exc)}")
                    unreadable += 1
                    unexpected_failure = unexpected_failure or _is_unexpected(exc)
                    continue
                read.append(f"{pod_name}/{container.name}")
                reads = [raw.splitlines()]
                previous_missing = False
                if _restart_count(pod, container.name) > 0:
                    try:
                        previous = _read_pod_log_safe(
                            api,
                            self._insecure_api,
                            pod_name,
                            namespace,
                            container.name,
                            self._tail_lines,
                            previous=True,
                            since_seconds=since_seconds,
                            timestamps=True,
                        )
                    except Exception as exc:
                        failures.append(f"{pod_name}/{container.name} (previous): {_describe(exc)}")
                        unexpected_failure = unexpected_failure or _is_unexpected(exc)
                        previous_missing = True
                    else:
                        reads.insert(0, previous.splitlines())
                before: list[str] = []
                during: list[str] = []
                for lines in reads:
                    truncated = truncated or len(lines) >= self._tail_lines
                    earlier, later = _split_timestamped(lines, baseline, window)
                    before.extend(earlier)
                    during.extend(later)
                if before:
                    baseline_parts.append(redact_secrets("\n".join(before)))
                if during:
                    text = redact_secrets("\n".join(during))
                    window_parts.append(text)
                    if previous_missing or not all(
                        _reaches_back_to(lines, baseline.start, self._tail_lines) for lines in reads
                    ):
                        incomplete_parts.append(text)
                    signals.append(
                        self._signal_for_log(pod_name, namespace, container.name, text, window.end)
                    )
        return WindowLogs(
            baseline_text="\n".join(baseline_parts),
            window_text="\n".join(window_parts),
            incomplete_window_text="\n".join(incomplete_parts),
            signals=signals,
            truncated=truncated,
            failures=failures,
            degraded=unexpected_failure or (attempted > 0 and unreadable == attempted),
            containers=tuple(read),
        )

    def read_recent(
        self,
        namespace: str,
        deployment: Optional[str],
        pod_selector: Optional[PodSelector],
        since_seconds: int,
    ) -> tuple[dict[str, list[str]], list[str]]:
        """Redacted, timestamped log lines of the last *since_seconds*, per "pod/container".

        Restarted containers' previous logs are included. Containers with no logs to give
        are skipped; other read failures are returned as one line each.
        """
        api = self._get_api()
        pod_list = self._list_pods(namespace, deployment, pod_selector)
        logs: dict[str, list[str]] = {}
        failures: list[str] = []
        for pod in pod_list.items:
            pod_name = pod.metadata.name
            containers = pod.spec.containers if (pod.spec and pod.spec.containers) else []
            for container in containers:
                key = f"{pod_name}/{container.name}"
                attempts = [False, True] if _restart_count(pod, container.name) > 0 else [False]
                for previous in attempts:
                    try:
                        raw = _read_pod_log_safe(
                            api,
                            self._insecure_api,
                            pod_name,
                            namespace,
                            container.name,
                            self._tail_lines,
                            previous=previous,
                            since_seconds=since_seconds,
                            timestamps=True,
                        )
                    except Exception as exc:
                        if _is_unexpected(exc):
                            label = " (previous)" if previous else ""
                            failures.append(f"{key}{label}: {_describe(exc)}")
                        continue
                    lines = [redact_secrets(line) for line in raw.splitlines() if line.strip()]
                    if lines:
                        logs.setdefault(key, []).extend(lines)
        return logs, failures

    def signals_from_raw(self, raw: dict[str, str], namespace: str) -> list[Signal]:
        """Build log error-rate signals from already-fetched raw log text."""
        now = datetime.now(timezone.utc)
        signals: list[Signal] = []
        for key, text in (("current", raw.get("current", "")), ("previous", raw.get("previous", ""))):
            if not text:
                continue
            error_count = sum(1 for ln in text.splitlines() if _ERROR_RE.search(ln))
            if error_count == 0:
                continue
            severity = (
                Severity.HIGH
                if error_count > 50
                else Severity.MEDIUM
                if error_count > 10
                else Severity.INFO
            )
            snippet = text[:500] if len(text) > 500 else text
            target = Target(kind="Pod", namespace=namespace, name=f"logs-{key}")
            signals.append(
                Signal(
                    ts=now,
                    source=SignalSource.LOGS,
                    kind=SignalKind.LOG_ERROR_RATE,
                    severity=severity,
                    target=target,
                    value=float(error_count),
                    message=snippet,
                )
            )
        return signals

    def collect_raw(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        pod_selector: Optional[PodSelector] = None,
    ) -> dict[str, str]:
        """
        Return raw (redacted) log text combined from all matching pods.

        Used by the CLI for drain3 log clustering. Reads both current logs
        and previous terminated container logs.

        Returns:
            {
                "current":  all current container logs joined by newline,
                "previous": all previous (terminated) container logs joined by newline,
            }
        Silently skips any pod/container that raises an exception.
        """
        raw, _signals = self.collect_combined(namespace, deployment, pod_selector)
        return raw

"""Window-aware container log collection."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

from kubernetes.client.exceptions import ApiException

from signalpilot.analysis.window import TimeWindow
from signalpilot.collectors.logs import LogsCollector
from tests.unit.conftest_k8s import ns


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


BASELINE = TimeWindow(T(13, 30), T(14))
WINDOW = TimeWindow(T(14), T(14, 30))


def _collector(log_text: str | None = None, error: Exception | None = None) -> tuple[LogsCollector, MagicMock]:
    collector = LogsCollector(tail_lines=100)
    api = MagicMock()
    api.list_namespaced_pod.return_value = ns(
        {"items": [{"metadata": {"name": "api-1"}, "spec": {"containers": [{"name": "app"}]}}]}
    )
    if error is not None:
        api.read_namespaced_pod_log.side_effect = error
    else:
        api.read_namespaced_pod_log.return_value = log_text
    collector._api = api
    return collector, api


def test_splits_lines_by_timestamp_and_redacts() -> None:
    collector, api = _collector("\n".join([
        "2026-12-22T13:40:00.000000001Z ERROR db timeout",
        "2026-12-22T14:10:00.5Z ERROR payment failed token=abcdef123",
        "    at com.shop.Pay.charge(Pay.java:42)",
        "2026-12-22T14:40:00Z INFO after the window",
    ]))
    out = collector.collect_window("shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15))
    assert out.baseline_text == "ERROR db timeout"
    assert out.window_text == "ERROR payment failed token=[REDACTED]\n    at com.shop.Pay.charge(Pay.java:42)"
    assert out.signals[0].value == 1.0
    assert out.signals[0].ts == WINDOW.end
    kwargs = api.read_namespaced_pod_log.call_args.kwargs
    assert kwargs["timestamps"] is True
    assert kwargs["since_seconds"] == 5400
    assert out.truncated is False
    assert out.failures == []


def test_read_failure_is_recorded_not_raised() -> None:
    collector, _ = _collector(error=RuntimeError("404 pod not found"))
    out = collector.collect_window("shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15))
    assert out.failures == ["api-1/app: 404 pod not found"]
    assert out.window_text == ""


def test_api_errors_are_recorded_without_headers_or_raw_body() -> None:
    error = ApiException(status=400, reason="Bad Request")
    error.body = '{"kind":"Status","message":"container \\"app\\" in pod \\"api-1\\" is waiting to start: ContainerCreating"}'
    error.headers = {"Audit-Id": "9092e9c7"}
    collector, _ = _collector(error=error)
    out = collector.collect_window("shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15))
    assert out.failures == [
        'api-1/app: HTTP 400: container "app" in pod "api-1" is waiting to start: ContainerCreating'
    ]


def test_tail_limit_marks_truncated() -> None:
    lines = [f"2026-12-22T14:{i % 30:02d}:00Z line {i}" for i in range(100)]
    collector, _ = _collector("\n".join(lines))
    out = collector.collect_window("shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15))
    assert out.truncated is True

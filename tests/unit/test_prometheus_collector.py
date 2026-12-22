"""Unit tests for the Prometheus collector with real-shaped API payloads."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from signalpilot.collectors.prometheus import PrometheusCollector, PrometheusQueryError
from signalpilot.models import Severity, SignalKind

T0 = 1797948000.0  # 2026-12-22T14:00:00Z
GET = "signalpilot.collectors.prometheus.httpx.get"


def _response(result: list[dict[str, Any]], result_type: str = "matrix") -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.text = ""
    resp.json.return_value = {"status": "success", "data": {"resultType": result_type, "result": result}}
    return resp


def _collector() -> PrometheusCollector:
    collector = PrometheusCollector()
    collector._base_url = "http://prom:9090"
    return collector


class TestQueryParsing:
    def test_instant_query_reads_data_result(self) -> None:
        payload = [{"metric": {"pod": "api-1"}, "value": [T0, "0.5"]}]
        with patch(GET, return_value=_response(payload, "vector")):
            assert _collector().query("up") == payload

    def test_http_error_names_status_and_query(self) -> None:
        bad = MagicMock(status_code=503, text="overloaded")
        with patch(GET, return_value=bad):
            with pytest.raises(PrometheusQueryError, match=r"HTTP 503.*query='up'"):
                _collector().query("up")

    def test_error_status_names_error_type(self) -> None:
        resp = MagicMock(status_code=200, text="")
        resp.json.return_value = {"status": "error", "errorType": "bad_data", "error": "parse error"}
        with patch(GET, return_value=resp):
            with pytest.raises(PrometheusQueryError, match="bad_data"):
                _collector().query("up(")

    def test_transport_error_is_raised(self) -> None:
        with patch(GET, side_effect=httpx.ConnectError("refused")):
            with pytest.raises(PrometheusQueryError, match="request failed"):
                _collector().query("up")

    def test_non_json_body_is_raised(self) -> None:
        resp = MagicMock(status_code=200, text="<html>login</html>")
        resp.json.side_effect = ValueError("Expecting value")
        with patch(GET, return_value=resp):
            with pytest.raises(PrometheusQueryError, match=r"non-JSON.*query='up'"):
                _collector().query("up")

    def test_success_without_result_is_raised(self) -> None:
        resp = MagicMock(status_code=200, text="")
        resp.json.return_value = {"status": "success", "result": []}
        with patch(GET, return_value=resp):
            with pytest.raises(PrometheusQueryError, match="no data.result"):
                _collector().query("up")


class TestRangeMode:
    def test_uses_query_range_with_window_and_step(self) -> None:
        with patch(GET, return_value=_response([])) as get:
            _collector().collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
        first = get.call_args_list[0]
        assert first.args[0] == "http://prom:9090/api/v1/query_range"
        params = first.kwargs["params"]
        assert params["start"] == f"{T0:.3f}"
        assert params["end"] == f"{T0 + 1800:.3f}"
        assert params["step"] == "15s"
        assert "[60s]" in params["query"]
        assert 'pod=~"api-.*"' in params["query"]
        assert "cfs_throttled_periods_total" in params["query"]

    def test_each_point_becomes_a_signal_at_its_sample_time(self) -> None:
        throttle = [
            {
                "metric": {"pod": "api-1", "container": "app"},
                "values": [[T0, "0.05"], [T0 + 15, "0.45"], [T0 + 30, "NaN"]],
            }
        ]

        def fake_get(url: str, params: dict[str, str], timeout: float) -> MagicMock:
            if "cfs_throttled" in params["query"]:
                return _response(throttle)
            return _response([])

        with patch(GET, side_effect=fake_get):
            signals = _collector().collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
        throttled = [s for s in signals if s.kind == SignalKind.CPU_THROTTLED]
        assert [round(s.value or 0, 2) for s in throttled] == [0.05, 0.45]
        assert throttled[1].ts == datetime.fromtimestamp(T0 + 15, tz=timezone.utc)
        assert throttled[1].severity == Severity.HIGH

    def test_error_rate_aggregates_by_pod(self) -> None:
        with patch(GET, return_value=_response([])) as get:
            _collector().collect("shop", "api", since_ts=T0, until_ts=T0 + 1800)
        queries = [c.kwargs["params"]["query"] for c in get.call_args_list]
        assert any(q.startswith("(sum by (pod) (rate(http_requests_total") for q in queries)

    def test_instant_mode_keeps_instant_endpoint(self) -> None:
        with patch(GET, return_value=_response([], "vector")) as get:
            _collector().collect("shop", "api")
        assert all(c.args[0].endswith("/api/v1/query") for c in get.call_args_list)
        assert "[5m]" in get.call_args_list[0].kwargs["params"]["query"]

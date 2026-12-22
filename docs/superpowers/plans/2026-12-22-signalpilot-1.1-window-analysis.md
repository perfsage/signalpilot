# SignalPilot 1.1 Window Analysis Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let `signalpilot analyze` and `signalpilot gate` analyse any past time window (a load test, an alert, an incident) and emit a versioned JSON envelope on stdout, and fix the Prometheus collector so it actually returns data.

**Architecture:** A new `analysis/window.py` parses and validates windows. Collectors gain an `until_ts` bound; Prometheus switches to range queries when a window is given. A new `analysis/window_collect.py` decides which sources can describe the window, reduces Prometheus range points to one peak per series for the RCA rules, and records per-source coverage. The pipeline gets a window branch that reuses a shared `_finish` tail. The CLI adds `--window`, `--baseline-window`, `--run-id` and `--format json`.

**Tech Stack:** Python 3.12, pydantic v2, typer 0.26 / click 8.4, httpx, polars, pytest (+ `unittest.mock`), ruff.

**Spec:** `docs/superpowers/specs/2026-12-22-signalpilot-1.1-window-analysis-design.md`

## Global Constraints

- Python ≥ 3.12; `from __future__ import annotations` in every module; strict typing on new code.
- Errors are raised, never swallowed silently; messages state what was attempted, what failed and the relevant values.
- `--json-out` keeps writing the raw `Analysis` model (unchanged from 1.0). The stable integration contract is the `--format json` envelope with `"schema": "perfsage.signalpilot.analysis/1.0"`.
- In `--format json` mode stdout contains only the envelope; human output and errors go to stderr.
- Usage errors exit 2; analysis failures and failed gates exit 1.
- Window limits: `end ≤ now + 60 s`, `end − start ≤ 24 h`, baseline ends at or before the window starts; default baseline is the same duration immediately before the window.
- Current-state sources (`kube_api`, `metrics_server`, `cadvisor`, `network`) are used only when the window ended within `snapshot_tolerance_s` (default 300 s) of now.
- Prometheus range step: `max(15, ceil((end − baseline_start) / 600))` seconds; `rate()` range: `max(4 × step, 60)` seconds.
- Version 1.1.0. Do not push a release tag without the owner's confirmation.
- Test command: `source .venv/bin/activate && pytest tests/unit -q -p no:cacheprovider`. Lint: `ruff check src tests` (use `ruff check --fix src tests` for import ordering only).

## File Structure

| File | Responsibility |
|---|---|
| `src/signalpilot/analysis/window.py` (create) | Window value types, parsing, validation, step choice, peak reduction |
| `src/signalpilot/analysis/window_collect.py` (create) | Run collectors for a window, decide sources, build coverage |
| `src/signalpilot/report/json_envelope.py` (create) | Versioned JSON envelope |
| `src/signalpilot/models.py` (modify) | `AnalysisWindow`, `SourceCoverage`, new `Analysis` fields |
| `src/signalpilot/collectors/prometheus.py` (rewrite) | Correct parsing, explicit errors, range queries, fixed PromQL |
| `src/signalpilot/collectors/base.py`, `events.py`, `kube_api.py`, `metrics_server.py`, `logs.py`, `registry.py` (modify) | `until_ts`, `exclude`, `registered_names()`, `collect_window` |
| `src/signalpilot/config.py` (modify) | `snapshot_tolerance_s` |
| `src/signalpilot/analysis/options.py`, `analysis/pipeline.py` (modify) | Window options; window branch; shared `_finish` |
| `src/signalpilot/cli.py` (modify) | Flags, JSON output, shared run/deliver helpers |
| `src/signalpilot/report/templates/report.html.j2` (modify) | Window banner and coverage table |
| `README.md`, `CHANGELOG.md`, `docs/JSON_OUTPUT.md`, `pyproject.toml`, `src/signalpilot/__init__.py`, `src/signalpilot/web/app.py` | Docs and version |

---

### Task 1: Window parsing and reduction (`analysis/window.py`)

**Files:**
- Create: `src/signalpilot/analysis/window.py`
- Test: `tests/unit/test_window.py`

**Interfaces:**
- Produces: `WindowError(ValueError)`; `TimeWindow(start: datetime, end: datetime)` frozen dataclass with `.duration_s -> float` and `.contains(ts) -> bool` (inclusive); `parse_time(text: str, now: datetime) -> datetime`; `parse_window(text: str, now: datetime) -> TimeWindow`; `default_baseline(window: TimeWindow) -> TimeWindow`; `validate_baseline(baseline: TimeWindow, window: TimeWindow) -> None`; `choose_step(start: datetime, end: datetime) -> int`; `rate_range_s(step_s: int) -> int`; `peak_per_series(signals: list[Signal], window: TimeWindow) -> list[Signal]`.

- [ ] **Step 1: Write the failing tests**

```python
"""Unit tests for window parsing, validation and peak reduction."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from signalpilot.analysis.window import (
    TimeWindow,
    WindowError,
    choose_step,
    default_baseline,
    parse_time,
    parse_window,
    peak_per_series,
    rate_range_s,
    validate_baseline,
)
from signalpilot.models import Severity, Signal, SignalKind, SignalSource, Target

NOW = datetime(2026, 12, 22, 15, 0, 0, tzinfo=timezone.utc)


class TestParseTime:
    def test_rfc3339_z(self) -> None:
        assert parse_time("2026-12-22T14:00:00Z", NOW) == datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)

    def test_rfc3339_offset_is_converted_to_utc(self) -> None:
        assert parse_time("2026-12-22T19:30:00+05:30", NOW) == datetime(
            2026, 12, 22, 14, 0, tzinfo=timezone.utc
        )

    def test_naive_timestamp_rejected(self) -> None:
        with pytest.raises(WindowError, match="no UTC offset"):
            parse_time("2026-12-22T14:00:00", NOW)

    def test_epoch_seconds(self) -> None:
        assert parse_time("1797948000", NOW) == datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)

    def test_epoch_milliseconds(self) -> None:
        assert parse_time("1797948000000", NOW) == datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)

    def test_now(self) -> None:
        assert parse_time("now", NOW) == NOW

    @pytest.mark.parametrize(
        ("text", "delta"),
        [
            ("now-45s", timedelta(seconds=45)),
            ("now-30m", timedelta(minutes=30)),
            ("now-2h", timedelta(hours=2)),
            ("now-1d", timedelta(days=1)),
        ],
    )
    def test_relative(self, text: str, delta: timedelta) -> None:
        assert parse_time(text, NOW) == NOW - delta

    def test_garbage_rejected(self) -> None:
        with pytest.raises(WindowError, match="not RFC 3339"):
            parse_time("yesterday", NOW)


class TestParseWindow:
    def test_valid_relative_window(self) -> None:
        w = parse_window("now-30m..now", NOW)
        assert w == TimeWindow(NOW - timedelta(minutes=30), NOW)
        assert w.duration_s == 1800

    def test_missing_separator(self) -> None:
        with pytest.raises(WindowError, match="START..END"):
            parse_window("now-30m", NOW)

    def test_reversed(self) -> None:
        with pytest.raises(WindowError, match="not before"):
            parse_window("now..now-30m", NOW)

    def test_future_end_rejected(self) -> None:
        with pytest.raises(WindowError, match="in the future"):
            parse_window("now-5m..2026-12-22T16:00:00Z", NOW)

    def test_end_within_tolerance_accepted(self) -> None:
        parse_window("now-5m..2026-12-22T15:00:30Z", NOW)

    def test_too_long_rejected(self) -> None:
        with pytest.raises(WindowError, match="maximum"):
            parse_window("now-2d..now", NOW)


class TestBaseline:
    def test_default_is_same_length_just_before(self) -> None:
        w = TimeWindow(NOW - timedelta(minutes=30), NOW)
        assert default_baseline(w) == TimeWindow(NOW - timedelta(minutes=60), NOW - timedelta(minutes=30))

    def test_overlap_rejected(self) -> None:
        with pytest.raises(WindowError, match="after the window starts"):
            validate_baseline(
                TimeWindow(NOW - timedelta(minutes=40), NOW - timedelta(minutes=20)),
                TimeWindow(NOW - timedelta(minutes=30), NOW),
            )

    def test_adjacent_accepted(self) -> None:
        validate_baseline(
            TimeWindow(NOW - timedelta(minutes=60), NOW - timedelta(minutes=30)),
            TimeWindow(NOW - timedelta(minutes=30), NOW),
        )


class TestStep:
    def test_short_span_uses_minimum(self) -> None:
        assert choose_step(NOW - timedelta(minutes=30), NOW) == 15

    def test_long_span_caps_points(self) -> None:
        assert choose_step(NOW - timedelta(hours=24), NOW) == 144

    def test_rate_range_minimum(self) -> None:
        assert rate_range_s(15) == 60

    def test_rate_range_scales_with_step(self) -> None:
        assert rate_range_s(144) == 576


def _sig(minutes_ago: int, value: float | None, pod: str = "api-1") -> Signal:
    return Signal(
        ts=NOW - timedelta(minutes=minutes_ago),
        source=SignalSource.PROMETHEUS,
        kind=SignalKind.CPU_THROTTLED,
        severity=Severity.INFO,
        target=Target(kind="Pod", namespace="shop", name=pod, container="app"),
        value=value,
        message="m",
    )


class TestPeakPerSeries:
    WINDOW = TimeWindow(NOW - timedelta(minutes=30), NOW)

    def test_keeps_highest_value_inside_window(self) -> None:
        peaks = peak_per_series([_sig(40, 0.9), _sig(20, 0.4), _sig(10, 0.6)], self.WINDOW)
        assert [p.value for p in peaks] == [0.6]

    def test_one_peak_per_series(self) -> None:
        sigs = [_sig(10, 0.2, "api-1"), _sig(5, 0.3, "api-2"), _sig(4, 0.1, "api-1")]
        assert {(p.target.name, p.value) for p in peak_per_series(sigs, self.WINDOW)} == {
            ("api-1", 0.2),
            ("api-2", 0.3),
        }

    def test_ignores_signals_without_value(self) -> None:
        assert peak_per_series([_sig(10, None)], self.WINDOW) == []
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_window.py -q -p no:cacheprovider`
Expected: FAIL with `ModuleNotFoundError: No module named 'signalpilot.analysis.window'`

- [ ] **Step 3: Implement `src/signalpilot/analysis/window.py`**

```python
"""Time windows for analysing an arbitrary period such as a load test or an incident."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from signalpilot.models import Signal

MAX_WINDOW = timedelta(hours=24)
FUTURE_TOLERANCE = timedelta(seconds=60)
MIN_STEP_S = 15
MAX_POINTS_PER_SERIES = 600
MIN_RATE_RANGE_S = 60
_EPOCH_MS_THRESHOLD = 1_000_000_000_000
_RELATIVE_RE = re.compile(r"^now(?:-(\d+)([smhd]))?$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class WindowError(ValueError):
    """A --window or --baseline-window value cannot be used."""


@dataclass(frozen=True)
class TimeWindow:
    """A closed time interval in UTC."""

    start: datetime
    end: datetime

    @property
    def duration_s(self) -> float:
        return (self.end - self.start).total_seconds()

    def contains(self, ts: datetime) -> bool:
        return self.start <= ts <= self.end


def parse_time(text: str, now: datetime) -> datetime:
    """Parse RFC 3339, epoch seconds/ms, ``now`` or ``now-<N><s|m|h|d>`` into UTC."""
    raw = text.strip()
    relative = _RELATIVE_RE.match(raw)
    if relative:
        amount, unit = relative.groups()
        if amount is None:
            return now
        return now - timedelta(seconds=int(amount) * _UNIT_SECONDS[unit])
    if raw.isdigit():
        value = int(raw)
        seconds = value / 1000 if value >= _EPOCH_MS_THRESHOLD else float(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise WindowError(
            f"'{raw}' is not RFC 3339, epoch seconds or milliseconds, 'now' or 'now-<N><s|m|h|d>'"
        ) from exc
    if parsed.tzinfo is None:
        raise WindowError(f"'{raw}' has no UTC offset; add 'Z' or an offset such as '+05:30'")
    return parsed.astimezone(timezone.utc)


def parse_window(text: str, now: datetime) -> TimeWindow:
    """Parse ``START..END`` and check order, the future bound and the maximum length."""
    if ".." not in text:
        raise WindowError(f"'{text}' must have the form START..END")
    start_raw, end_raw = text.split("..", 1)
    start = parse_time(start_raw, now)
    end = parse_time(end_raw, now)
    if start >= end:
        raise WindowError(f"start {start.isoformat()} is not before end {end.isoformat()}")
    if end > now + FUTURE_TOLERANCE:
        raise WindowError(f"end {end.isoformat()} is in the future (now is {now.isoformat()})")
    if end - start > MAX_WINDOW:
        raise WindowError(f"window lasts {end - start}; the maximum is {MAX_WINDOW}")
    return TimeWindow(start=start, end=end)


def default_baseline(window: TimeWindow) -> TimeWindow:
    """The same duration immediately before *window*."""
    return TimeWindow(start=window.start - (window.end - window.start), end=window.start)


def validate_baseline(baseline: TimeWindow, window: TimeWindow) -> None:
    """Reject a baseline that overlaps the analysis window."""
    if baseline.end > window.start:
        raise WindowError(
            f"baseline ends at {baseline.end.isoformat()}, after the window starts at "
            f"{window.start.isoformat()}"
        )


def choose_step(start: datetime, end: datetime) -> int:
    """Prometheus range step: at least 15 s and at most about 600 points per series."""
    span_s = (end - start).total_seconds()
    return max(MIN_STEP_S, math.ceil(span_s / MAX_POINTS_PER_SERIES))


def rate_range_s(step_s: int) -> int:
    """Range for ``rate()`` so every evaluation covers several scrapes."""
    return max(4 * step_s, MIN_RATE_RANGE_S)


def peak_per_series(signals: list[Signal], window: TimeWindow) -> list[Signal]:
    """Keep the highest-valued signal per (kind, target) inside *window*."""
    peaks: dict[tuple[str, str, str, str], Signal] = {}
    for sig in signals:
        if sig.value is None or not window.contains(sig.ts):
            continue
        key = (sig.kind.value, sig.target.kind, sig.target.name, sig.target.container or "")
        best = peaks.get(key)
        if best is None or sig.value > (best.value or 0.0):
            peaks[key] = sig
    return sorted(peaks.values(), key=lambda s: (s.kind.value, s.target.name, s.ts))
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/unit/test_window.py -q -p no:cacheprovider`
Expected: PASS (all tests)

- [ ] **Step 5: Commit**

```bash
git add src/signalpilot/analysis/window.py tests/unit/test_window.py
git commit -m "feat(window): parse and validate analysis windows"
```

---

### Task 2: Window fields on the Analysis model

**Files:**
- Modify: `src/signalpilot/models.py` (insert before `class Analysis`, add three fields to `Analysis`)
- Test: `tests/unit/test_models_window.py`

**Interfaces:**
- Produces: `AnalysisWindow(start, end, baseline_start, baseline_end: datetime, step_s: int ≥ 1)`; `SourceCoverage(source: str, status: Literal["ok","partial","skipped","failed"], detail: str = "")`; `Analysis.run_id: Optional[str]`, `Analysis.window: Optional[AnalysisWindow]`, `Analysis.source_coverage: list[SourceCoverage]`.

- [ ] **Step 1: Write the failing tests**

```python
"""Window fields on the Analysis model."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from signalpilot.models import Analysis, AnalysisWindow, SourceCoverage

T = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)


def test_analysis_defaults_have_no_window() -> None:
    a = Analysis(id="a1", ts=T, namespace="shop", deploy_change=None)
    assert a.window is None
    assert a.run_id is None
    assert a.source_coverage == []


def test_window_fields_round_trip_through_json() -> None:
    a = Analysis(
        id="a1",
        ts=T,
        namespace="shop",
        deploy_change=None,
        run_id="run-7",
        window=AnalysisWindow(start=T, end=T, baseline_start=T, baseline_end=T, step_s=15),
        source_coverage=[SourceCoverage(source="prometheus", status="ok", detail="range query")],
    )
    again = Analysis.model_validate_json(a.model_dump_json())
    assert again.window == a.window
    assert again.run_id == "run-7"
    assert again.source_coverage[0].status == "ok"


def test_coverage_status_is_restricted() -> None:
    with pytest.raises(ValidationError):
        SourceCoverage(source="prometheus", status="great")


def test_stored_1_0_analysis_still_loads() -> None:
    legacy = '{"id":"a1","ts":"2026-06-17T10:00:00Z","namespace":"shop","deploy_change":null}'
    assert Analysis.model_validate_json(legacy).window is None
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_models_window.py -q -p no:cacheprovider`
Expected: FAIL with `ImportError: cannot import name 'AnalysisWindow'`

- [ ] **Step 3: Add the models**

In `src/signalpilot/models.py`, insert immediately before `class Analysis(BaseModel):`:

```python
class AnalysisWindow(BaseModel):
    """Time range of a window analysis (UTC)."""

    start: datetime
    end: datetime
    baseline_start: datetime
    baseline_end: datetime
    step_s: int = Field(ge=1)


class SourceCoverage(BaseModel):
    """How much of the requested window a signal source could describe."""

    source: str
    status: Literal["ok", "partial", "skipped", "failed"]
    detail: str = ""


```

Then append these fields at the end of `class Analysis` (after `duration_s: Optional[float] = None`):

```python
    run_id: Optional[str] = None
    window: Optional[AnalysisWindow] = None
    source_coverage: list[SourceCoverage] = Field(default_factory=list)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/unit/test_models_window.py tests/unit/test_models.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/signalpilot/models.py tests/unit/test_models_window.py
git commit -m "feat(models): record analysis window, run id and source coverage"
```

---

### Task 3: Prometheus collector: correct parsing, explicit errors, range queries

**Files:**
- Rewrite: `src/signalpilot/collectors/prometheus.py`
- Test: `tests/unit/test_prometheus_collector.py`

**Interfaces:**
- Consumes: `choose_step`, `rate_range_s` from Task 1.
- Produces: `PrometheusQueryError(RuntimeError)`; `PrometheusCollector.query(promql: str) -> list[dict[str, Any]]`; `PrometheusCollector.query_range(promql: str, start_ts: float, end_ts: float, step_s: int) -> list[dict[str, Any]]`; `PrometheusCollector.collect(namespace, deployment=None, since_ts=None, until_ts=None, **kwargs) -> list[Signal]` (range mode when both bounds are set; one signal per sample point, stamped with the sample time).

- [ ] **Step 1: Write the failing tests**

```python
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
        assert any(q.startswith("sum by (pod) (rate(http_requests_total") for q in queries)

    def test_instant_mode_keeps_instant_endpoint(self) -> None:
        with patch(GET, return_value=_response([], "vector")) as get:
            _collector().collect("shop", "api")
        assert all(c.args[0].endswith("/api/v1/query") for c in get.call_args_list)
        assert "[5m]" in get.call_args_list[0].kwargs["params"]["query"]
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_prometheus_collector.py -q -p no:cacheprovider`
Expected: FAIL with `ImportError: cannot import name 'PrometheusQueryError'`

- [ ] **Step 3: Replace `src/signalpilot/collectors/prometheus.py`**

```python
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

Point = tuple[dict[str, str], datetime, float]
Fetch = Callable[[str], list[Point]]


class PrometheusQueryError(RuntimeError):
    """A Prometheus HTTP API call failed."""


def _selector(namespace: str, deployment: Optional[str]) -> str:
    selector = f'namespace="{namespace}"'
    if deployment:
        selector += f', pod=~"{deployment}-.*"'
    return selector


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

    def is_available(self) -> bool:
        """Check if Prometheus is reachable. Cache the URL."""
        urls = []
        if self._settings.prometheus_url:
            urls.append(self._settings.prometheus_url)
        urls.extend(COMMON_PROMETHEUS_URLS)

        for url in urls:
            try:
                r = httpx.get(f"{url}/api/v1/query", params={"query": "up"}, timeout=3.0)
                if r.status_code == 200:
                    self._base_url = url
                    return True
            except Exception:
                continue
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
            return []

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

        signals: list[Signal] = []
        signals.extend(self._collect_cpu_throttle(namespace, deployment, fetch, rate_range))
        signals.extend(self._collect_mem_working_set(namespace, deployment, fetch))
        signals.extend(self._collect_error_rate(namespace, fetch, rate_range))
        signals.extend(self._collect_latency(namespace, fetch, rate_range))
        return signals

    def query(self, promql: str) -> list[dict[str, Any]]:
        """Execute a PromQL instant query and return ``data.result``."""
        return self._get("/api/v1/query", {"query": promql})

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
            response = httpx.get(url, params=params, timeout=self._settings.prometheus_timeout_s)
        except httpx.HTTPError as exc:
            raise PrometheusQueryError(
                f"Prometheus request failed: url={url} query={promql!r} error={exc}"
            ) from exc
        if response.status_code != 200:
            raise PrometheusQueryError(
                f"Prometheus returned HTTP {response.status_code}: url={url} query={promql!r} "
                f"body={response.text[:200]!r}"
            )
        payload = response.json()
        if payload.get("status") != "success":
            raise PrometheusQueryError(
                f"Prometheus query failed: url={url} query={promql!r} "
                f"errorType={payload.get('errorType')} error={payload.get('error')}"
            )
        result: list[dict[str, Any]] = payload.get("data", {}).get("result", [])
        return result

    def _collect_cpu_throttle(
        self, namespace: str, deployment: Optional[str], fetch: Fetch, rate_range: str
    ) -> list[Signal]:
        selector = _selector(namespace, deployment)
        promql = (
            f"rate(container_cpu_cfs_throttled_periods_total{{{selector}}}[{rate_range}]) / "
            f"rate(container_cpu_cfs_periods_total{{{selector}}}[{rate_range}])"
        )
        signals: list[Signal] = []
        for metric, ts, value in fetch(promql):
            if value < 0.01:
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

    def _collect_error_rate(self, namespace: str, fetch: Fetch, rate_range: str) -> list[Signal]:
        """HTTP 5xx ratio per pod, if application request counters exist."""
        selector = f'namespace="{namespace}"'
        queries = [
            f'sum by (pod) (rate({metric}{{status=~"5..",{selector}}}[{rate_range}])) / '
            f"sum by (pod) (rate({metric}{{{selector}}}[{rate_range}]))"
            for metric in ("http_requests_total", "requests_total")
        ]
        signals: list[Signal] = []
        for promql in queries:
            for metric, ts, value in fetch(promql):
                if value < 0.01:
                    continue
                severity = Severity.CRITICAL if value > 0.5 else Severity.HIGH if value > 0.1 else Severity.MEDIUM
                signals.append(Signal(
                    ts=ts,
                    source=SignalSource.PROMETHEUS,
                    kind=SignalKind.ERROR_RATE,
                    severity=severity,
                    target=Target(
                        kind="Deployment", namespace=namespace,
                        name=metric.get("pod", "").rsplit("-", 2)[0] or "unknown",
                    ),
                    value=value,
                    message=f"HTTP error rate: {value:.1%}",
                ))
            if signals:
                break
        return signals

    def _collect_latency(self, namespace: str, fetch: Fetch, rate_range: str) -> list[Signal]:
        """p95/p99 latency from request duration histograms, if they exist."""
        selector = f'namespace="{namespace}"'
        signals: list[Signal] = []
        for quantile, kind in (("0.95", SignalKind.LATENCY_P95), ("0.99", SignalKind.LATENCY_P99)):
            label = "95" if quantile == "0.95" else "99"
            for bucket in ("http_request_duration_seconds_bucket", "request_duration_seconds_bucket"):
                promql = f"histogram_quantile({quantile}, rate({bucket}{{{selector}}}[{rate_range}]))"
                found: list[Signal] = []
                for metric, ts, value in fetch(promql):
                    if value <= 0:
                        continue
                    severity = Severity.HIGH if value > 1.0 else Severity.MEDIUM if value > 0.5 else Severity.INFO
                    found.append(Signal(
                        ts=ts,
                        source=SignalSource.PROMETHEUS,
                        kind=kind,
                        severity=severity,
                        target=Target(
                            kind="Deployment", namespace=namespace,
                            name=metric.get("deployment") or "unknown",
                        ),
                        value=value,
                        message=f"Latency p{label}: {value * 1000:.0f}ms",
                    ))
                if found:
                    signals.extend(found)
                    break
        return signals
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/unit/test_prometheus_collector.py tests/unit/test_html_report.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/signalpilot/collectors/prometheus.py tests/unit/test_prometheus_collector.py
git commit -m "fix(prometheus): parse data.result, raise on errors, add range queries"
```

---

### Task 4: Upper time bound for collectors; registry `exclude` and `registered_names`

**Files:**
- Modify: `src/signalpilot/collectors/base.py`, `events.py`, `kube_api.py`, `metrics_server.py`, `logs.py` (`collect` only), `registry.py`
- Test: `tests/unit/test_collectors_until.py`

**Interfaces:**
- Produces: every collector's `collect` accepts `until_ts: Optional[float] = None` (explicitly or via `**kwargs`); `EventsCollector.collect` drops events after `until_ts`; `CollectorRegistry.collect_all(..., until_ts: Optional[float] = None, exclude: frozenset[str] = frozenset())`; `CollectorRegistry.registered_names() -> list[str]`.

- [ ] **Step 1: Write the failing tests**

```python
"""Upper time bound for collectors and registry filtering."""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Optional
from unittest.mock import MagicMock

import pytest

from signalpilot.collectors.base import BaseCollector
from signalpilot.collectors.cadvisor import CAdvisorCollector
from signalpilot.collectors.events import EventsCollector
from signalpilot.collectors.kube_api import KubeApiCollector
from signalpilot.collectors.logs import LogsCollector
from signalpilot.collectors.metrics_server import MetricsServerCollector
from signalpilot.collectors.network import NetworkCollector
from signalpilot.collectors.prometheus import PrometheusCollector
from signalpilot.collectors.registry import CollectorRegistry
from signalpilot.models import Signal
from tests.unit.conftest_k8s import ns


@pytest.mark.parametrize(
    "cls",
    [
        KubeApiCollector,
        EventsCollector,
        MetricsServerCollector,
        LogsCollector,
        CAdvisorCollector,
        NetworkCollector,
        PrometheusCollector,
    ],
)
def test_every_collector_accepts_until_ts(cls: type) -> None:
    params = inspect.signature(cls.collect).parameters
    assert "until_ts" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _event(ts: str) -> SimpleNamespace:
    return ns({
        "type": "Warning",
        "reason": "BackOff",
        "message": "back-off restarting",
        "last_timestamp": ts,
        "involved_object": {"kind": "Pod", "name": "api-1"},
    })


def test_events_after_until_are_dropped() -> None:
    collector = EventsCollector()
    api = MagicMock()
    api.list_namespaced_event.return_value = SimpleNamespace(
        items=[_event("2026-12-22T14:10:00Z"), _event("2026-12-22T14:40:00Z")]
    )
    collector._api = api
    since = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc).timestamp()
    until = datetime(2026, 12, 22, 14, 30, tzinfo=timezone.utc).timestamp()
    signals = collector.collect("shop", since_ts=since, until_ts=until)
    assert [s.ts.minute for s in signals] == [10]


class _Recorder(BaseCollector):
    def __init__(self, name: str) -> None:
        self.name = name
        self.calls: list[tuple[Optional[float], Optional[float]]] = []

    def is_available(self) -> bool:
        return True

    def collect(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        until_ts: Optional[float] = None,
        **kwargs: Any,
    ) -> list[Signal]:
        self.calls.append((since_ts, until_ts))
        return []


def test_registry_passes_until_and_honours_exclude() -> None:
    registry = CollectorRegistry()
    prometheus, kube = _Recorder("prometheus"), _Recorder("kube_api")
    registry.register(prometheus)
    registry.register(kube)
    result = registry.collect_all(
        "shop",
        since_ts=1.0,
        until_ts=2.0,
        require_core=False,
        pod_selector=MagicMock(),
        exclude=frozenset({"kube_api"}),
    )
    assert prometheus.calls == [(1.0, 2.0)]
    assert kube.calls == []
    assert result.succeeded == ["prometheus"]
    assert registry.registered_names() == ["prometheus", "kube_api"]
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_collectors_until.py -q -p no:cacheprovider`
Expected: FAIL (`until_ts` missing on `KubeApiCollector`, `EventsCollector`, `MetricsServerCollector`, `LogsCollector`; `collect_all() got an unexpected keyword argument 'until_ts'`)

- [ ] **Step 3: Implement**

`src/signalpilot/collectors/base.py`: replace the `collect` declaration with:

```python
    @abstractmethod
    def collect(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        until_ts: Optional[float] = None,
    ) -> list[Signal]:
        """Collect and return normalized Signals from this source.

        Args:
            namespace: Kubernetes namespace to query.
            deployment: Optional deployment name to scope the query.
            since_ts: Unix timestamp lower bound; only signals after this time.
            until_ts: Unix timestamp upper bound; only signals up to this time.
                Current-state sources ignore it.

        Returns:
            List of Signal objects from this source.
        """
        ...
```

`kube_api.py`, `metrics_server.py`, `events.py` and `logs.py`: in each `collect` signature, add a last parameter after `pod_selector`:

```python
        until_ts: Optional[float] = None,
```

`events.py`: after the `cutoff = (...)` block add

```python
        upper = datetime.fromtimestamp(until_ts, tz=timezone.utc) if until_ts else None
```

and after `if event_ts < cutoff: continue` add

```python
            if upper is not None and event_ts > upper:
                continue
```

`registry.py`: add a method after `register`:

```python
    def registered_names(self) -> list[str]:
        """Names of registered collectors, without re-probing availability."""
        return [c.name for c in self._collectors]
```

and replace `collect_all` with:

```python
    def collect_all(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        since_ts: Optional[float] = None,
        *,
        until_ts: Optional[float] = None,
        require_core: bool = True,
        pod_selector: Optional[PodSelector] = None,
        on_collector_done: Optional[CollectorDoneCallback] = None,
        exclude: frozenset[str] = frozenset(),
    ) -> CollectionResult:
        """Run registered collectors (minus *exclude*) and return combined signals + health."""
        result = CollectionResult()
        selector = pod_selector or resolve_pod_selector(
            namespace, deployment, settings=self._settings
        )
        selected = [c for c in self._collectors if c.name not in exclude]
        total = len(selected)
        done_count = 0

        def _run_collector(collector: BaseCollector) -> tuple[str, list[Signal] | None, str | None]:
            name = collector.name
            try:
                batch = collector.collect(
                    namespace=namespace,
                    deployment=deployment,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    pod_selector=selector,
                )
                return name, batch, None
            except Exception as exc:
                return name, None, str(exc)

        workers = getattr(self._settings, "collector_concurrency", 4) if self._settings else 4
        workers = max(1, min(workers, total or 1))

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_run_collector, c): c for c in selected}
            for future in as_completed(futures):
                name, batch, err = future.result()
                done_count += 1
                if on_collector_done:
                    on_collector_done(name, done_count, total)
                if err is not None:
                    msg = f"{name}: {err}"
                    result.errors.append(msg)
                    result.failed.append(name)
                    level = logging.WARNING if name in _CORE_COLLECTORS else logging.DEBUG
                    logger.log(level, "Collector %s failed: %s", name, err)
                else:
                    result.signals.extend(batch or [])
                    result.succeeded.append(name)

        if require_core:
            core_registered = [c.name for c in selected if c.name in _CORE_COLLECTORS]
            core_succeeded = [n for n in result.succeeded if n in _CORE_COLLECTORS]
            core_failed = [n for n in result.failed if n in _CORE_COLLECTORS]

            if core_registered and not core_succeeded:
                raise InsufficientDataError(
                    f"Core collectors failed ({', '.join(core_failed or core_registered)}). "
                    f"Errors: {'; '.join(result.errors) or 'none'}"
                )
            if not result.succeeded:
                raise InsufficientDataError(
                    f"No collectors succeeded. Errors: {'; '.join(result.errors) or 'none'}"
                )

        return result
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/unit/test_collectors_until.py tests/unit/test_registry.py tests/unit/test_collectors_events.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/signalpilot/collectors tests/unit/test_collectors_until.py
git commit -m "feat(collectors): upper time bound and registry exclude for window analysis"
```

---

### Task 5: Window-aware log collection

**Files:**
- Modify: `src/signalpilot/collectors/logs.py`
- Test: `tests/unit/test_collectors_logs_window.py`

**Interfaces:**
- Consumes: `TimeWindow` (Task 1).
- Produces: `WindowLogs(baseline_text: str, window_text: str, signals: list[Signal], truncated: bool, failures: list[str])` frozen dataclass; `LogsCollector.collect_window(namespace: str, deployment: Optional[str], pod_selector: Optional[PodSelector], baseline: TimeWindow, window: TimeWindow, now: datetime) -> WindowLogs`. Per-container read failures are recorded in `failures` as `"<pod>/<container>: <error>"`; a failure to list pods raises.

- [ ] **Step 1: Write the failing tests**

```python
"""Window-aware container log collection."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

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


def test_tail_limit_marks_truncated() -> None:
    lines = [f"2026-12-22T14:{i % 30:02d}:00Z line {i}" for i in range(100)]
    collector, _ = _collector("\n".join(lines))
    out = collector.collect_window("shop", None, MagicMock(label_selector="app=api"), BASELINE, WINDOW, now=T(15))
    assert out.truncated is True
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_collectors_logs_window.py -q -p no:cacheprovider`
Expected: FAIL with `AttributeError: 'LogsCollector' object has no attribute 'collect_window'`

- [ ] **Step 3: Implement**

In `src/signalpilot/collectors/logs.py`:

Replace the imports block at the top with:

```python
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from kubernetes import client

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
```

Replace `_read_pod_log_safe` with:

```python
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
```

Add this method to `LogsCollector` (after `collect_combined`):

```python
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
        signals: list[Signal] = []
        failures: list[str] = []
        truncated = False
        for pod in pod_list.items:
            pod_name = pod.metadata.name
            containers = pod.spec.containers if (pod.spec and pod.spec.containers) else []
            for container in containers:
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
                    failures.append(f"{pod_name}/{container.name}: {exc}")
                    continue
                lines = raw.splitlines()
                truncated = truncated or len(lines) >= self._tail_lines
                before, during = _split_timestamped(lines, baseline, window)
                if before:
                    baseline_parts.append(redact_secrets("\n".join(before)))
                if during:
                    text = redact_secrets("\n".join(during))
                    window_parts.append(text)
                    signals.append(
                        self._signal_for_log(pod_name, namespace, container.name, text, window.end)
                    )
        return WindowLogs(
            baseline_text="\n".join(baseline_parts),
            window_text="\n".join(window_parts),
            signals=signals,
            truncated=truncated,
            failures=failures,
        )
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/unit/test_collectors_logs_window.py tests/unit/test_collectors_logs.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/signalpilot/collectors/logs.py tests/unit/test_collectors_logs_window.py
git commit -m "feat(logs): split container logs into baseline and window by timestamp"
```

---

### Task 6: Window collection and source coverage (`analysis/window_collect.py`)

**Files:**
- Create: `src/signalpilot/analysis/window_collect.py`
- Modify: `src/signalpilot/config.py` (add `snapshot_tolerance_s: int = 300` after `collector_concurrency`, under a `# Window analysis` comment)
- Test: `tests/unit/test_window_collect.py`

**Interfaces:**
- Consumes: Task 1 (`TimeWindow`, `choose_step`, `peak_per_series`), Task 2 (`AnalysisWindow`, `SourceCoverage`), Task 4 (`registered_names`, `collect_all(..., until_ts, exclude)`), Task 5 (`WindowLogs`, `collect_window`).
- Produces: `SNAPSHOT_SOURCES: frozenset[str]`; `WindowCollection(window, rca_signals, timeline_signals, baseline_logs, window_logs, coverage, errors, succeeded, degraded)` frozen dataclass; `collect_for_window(namespace, deployment, window, baseline, *, settings, pod_selector, registry, logs, now, on_collector_done=None) -> WindowCollection`. Raises `InsufficientDataError` when the window is historical and Prometheus is not registered, or when neither Prometheus nor events succeeded.

- [ ] **Step 1: Write the failing tests**

```python
"""Window collection: source selection, peak reduction and coverage."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from unittest.mock import MagicMock

import pytest

from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection, collect_for_window
from signalpilot.collectors.logs import WindowLogs
from signalpilot.collectors.registry import CollectionResult, InsufficientDataError
from signalpilot.config import Settings
from signalpilot.models import Severity, Signal, SignalKind, SignalSource, Target


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


WINDOW = TimeWindow(T(14), T(14, 30))
BASELINE = TimeWindow(T(13, 30), T(14))


def _sig(source: SignalSource, kind: SignalKind, ts: datetime, value: Optional[float] = None) -> Signal:
    return Signal(
        ts=ts, source=source, kind=kind, severity=Severity.HIGH,
        target=Target(kind="Pod", namespace="shop", name="api-1", container="app"),
        value=value, message="m",
    )


def _registry(names: list[str], result: CollectionResult) -> MagicMock:
    registry = MagicMock()
    registry.registered_names.return_value = names
    registry.collect_all.return_value = result
    return registry


def _logs(window_logs: Optional[WindowLogs] = None, error: Optional[Exception] = None) -> MagicMock:
    logs = MagicMock()
    if error is not None:
        logs.collect_window.side_effect = error
    else:
        logs.collect_window.return_value = window_logs or WindowLogs(
            baseline_text="", window_text="", signals=[], truncated=False, failures=[]
        )
    return logs


def _run(
    registry: MagicMock,
    logs: MagicMock,
    now: datetime,
    window: TimeWindow = WINDOW,
    baseline: TimeWindow = BASELINE,
) -> WindowCollection:
    return collect_for_window(
        "shop", "api", window, baseline,
        settings=Settings(), pod_selector=MagicMock(), registry=registry, logs=logs, now=now,
    )


class TestHistoricalWindow:
    def test_skips_current_state_sources_and_reduces_prometheus_to_peaks(self) -> None:
        result = CollectionResult(
            signals=[
                _sig(SignalSource.PROMETHEUS, SignalKind.CPU_THROTTLED, T(13, 40), 0.9),
                _sig(SignalSource.PROMETHEUS, SignalKind.CPU_THROTTLED, T(14, 10), 0.4),
                _sig(SignalSource.PROMETHEUS, SignalKind.CPU_THROTTLED, T(14, 20), 0.6),
                _sig(SignalSource.EVENTS, SignalKind.EVENT, T(13, 45)),
                _sig(SignalSource.EVENTS, SignalKind.EVENT, T(14, 5)),
            ],
            succeeded=["prometheus", "events"],
        )
        registry = _registry(["kube_api", "events", "prometheus", "metrics_server"], result)
        out = _run(registry, _logs(), now=T(17))

        kwargs = registry.collect_all.call_args.kwargs
        assert kwargs["exclude"] == frozenset({"kube_api", "metrics_server", "cadvisor", "network"})
        assert kwargs["since_ts"] == BASELINE.start.timestamp()
        assert kwargs["until_ts"] == WINDOW.end.timestamp()
        assert [s.value for s in out.rca_signals if s.source == SignalSource.PROMETHEUS] == [0.6]
        assert [s.ts for s in out.rca_signals if s.source == SignalSource.EVENTS] == [T(14, 5)]
        assert len(out.timeline_signals) == 5
        coverage = {c.source: c for c in out.coverage}
        assert coverage["kube_api"].status == "skipped"
        assert coverage["metrics_server"].status == "skipped"
        assert coverage["prometheus"].status == "ok"
        assert coverage["prometheus"].detail == "range query, step 15s"
        assert coverage["events"].status == "partial"
        assert out.window.step_s == 15
        assert out.degraded is False

    def test_needs_prometheus(self) -> None:
        registry = _registry(["kube_api", "events"], CollectionResult())
        with pytest.raises(InsufficientDataError, match="needs Prometheus"):
            _run(registry, _logs(), now=T(17))
        registry.collect_all.assert_not_called()


class TestRecentWindow:
    SHORT = TimeWindow(T(14), T(14, 10))
    SHORT_BASELINE = TimeWindow(T(13, 50), T(14))

    def test_includes_current_state_sources(self) -> None:
        result = CollectionResult(
            signals=[_sig(SignalSource.KUBE_API, SignalKind.CRASH_LOOP, T(9))],
            succeeded=["kube_api", "events"],
        )
        registry = _registry(["kube_api", "events"], result)
        out = _run(registry, _logs(), now=T(14, 12), window=self.SHORT, baseline=self.SHORT_BASELINE)
        assert registry.collect_all.call_args.kwargs["exclude"] == frozenset()
        assert [s.kind for s in out.rca_signals] == [SignalKind.CRASH_LOOP]
        coverage = {c.source: c for c in out.coverage}
        assert coverage["kube_api"].status == "ok"
        assert coverage["prometheus"].status == "skipped"
        assert coverage["events"].status == "ok"

    def test_fails_when_prometheus_and_events_both_fail(self) -> None:
        result = CollectionResult(
            errors=["events: boom", "prometheus: down"],
            failed=["events", "prometheus"],
            succeeded=["kube_api"],
        )
        registry = _registry(["kube_api", "events", "prometheus"], result)
        with pytest.raises(InsufficientDataError, match="Prometheus or Kubernetes events"):
            _run(registry, _logs(), now=T(14, 12), window=self.SHORT, baseline=self.SHORT_BASELINE)


class TestLogsCoverage:
    def test_log_failures_mark_partial_and_degraded(self) -> None:
        registry = _registry(["events", "prometheus"], CollectionResult(succeeded=["events", "prometheus"]))
        window_logs = WindowLogs(
            baseline_text="a", window_text="b", signals=[], truncated=True, failures=["api-1/app: 404"]
        )
        out = _run(registry, _logs(window_logs), now=T(17))
        logs_coverage = {c.source: c for c in out.coverage}["logs"]
        assert logs_coverage.status == "partial"
        assert "tail limit" in logs_coverage.detail
        assert "api-1/app: 404" in logs_coverage.detail
        assert out.degraded is True
        assert (out.baseline_logs, out.window_logs) == ("a", "b")

    def test_log_exception_is_recorded(self) -> None:
        registry = _registry(["events", "prometheus"], CollectionResult(succeeded=["events", "prometheus"]))
        out = _run(registry, _logs(error=RuntimeError("api down")), now=T(17))
        assert {c.source: c.status for c in out.coverage}["logs"] == "failed"
        assert "logs: api down" in out.errors
        assert out.degraded is True
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_window_collect.py -q -p no:cacheprovider`
Expected: FAIL with `ModuleNotFoundError: No module named 'signalpilot.analysis.window_collect'`

- [ ] **Step 3: Add the setting**

In `src/signalpilot/config.py`, after `collector_concurrency: int = 4` add:

```python

    # Window analysis: current-state sources are used only for windows that ended this recently
    snapshot_tolerance_s: int = 300
```

- [ ] **Step 4: Implement `src/signalpilot/analysis/window_collect.py`**

```python
"""Collect signals for an arbitrary time window and record what each source could see."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal, Optional

from signalpilot.analysis.window import TimeWindow, choose_step, peak_per_series
from signalpilot.collectors.logs import LogsCollector, WindowLogs
from signalpilot.collectors.registry import (
    CollectionResult,
    CollectorDoneCallback,
    CollectorRegistry,
    InsufficientDataError,
)
from signalpilot.config import Settings
from signalpilot.kubernetes.pod_selector import PodSelector
from signalpilot.models import AnalysisWindow, Signal, SignalSource, SourceCoverage

SNAPSHOT_SOURCES = frozenset({"kube_api", "metrics_server", "cadvisor", "network"})
EVENT_RETENTION = timedelta(hours=1)


@dataclass(frozen=True)
class WindowCollection:
    """Signals, logs and coverage for one window analysis."""

    window: AnalysisWindow
    rca_signals: list[Signal]
    timeline_signals: list[Signal]
    baseline_logs: str
    window_logs: str
    coverage: list[SourceCoverage]
    errors: list[str]
    succeeded: list[str]
    degraded: bool


def collect_for_window(
    namespace: str,
    deployment: Optional[str],
    window: TimeWindow,
    baseline: TimeWindow,
    *,
    settings: Settings,
    pod_selector: PodSelector,
    registry: CollectorRegistry,
    logs: LogsCollector,
    now: datetime,
    on_collector_done: Optional[CollectorDoneCallback] = None,
) -> WindowCollection:
    """Run every source that can describe ``[baseline.start, window.end]``."""
    step_s = choose_step(baseline.start, window.end)
    ended_ago_s = (now - window.end).total_seconds()
    include_snapshot = ended_ago_s <= settings.snapshot_tolerance_s
    registered = registry.registered_names()
    if not include_snapshot and "prometheus" not in registered:
        raise InsufficientDataError(
            f"Analysing a window that ended {ended_ago_s / 60:.0f} min ago needs Prometheus; "
            "none was reachable at SIGNALPILOT_PROMETHEUS_URL or the common in-cluster "
            "addresses. Set SIGNALPILOT_PROMETHEUS_URL."
        )
    exclude = frozenset() if include_snapshot else SNAPSHOT_SOURCES
    result = registry.collect_all(
        namespace,
        deployment,
        since_ts=baseline.start.timestamp(),
        until_ts=window.end.timestamp(),
        require_core=False,
        pod_selector=pod_selector,
        on_collector_done=on_collector_done,
        exclude=exclude,
    )
    if not {"prometheus", "events"} & set(result.succeeded):
        raise InsufficientDataError(
            "Window analysis needs Prometheus or Kubernetes events; neither succeeded. "
            f"Errors: {'; '.join(result.errors) or 'none'}"
        )

    prometheus_points = [s for s in result.signals if s.source == SignalSource.PROMETHEUS]
    rca_signals = [
        s for s in result.signals
        if s.source != SignalSource.PROMETHEUS
        and (s.source.value in SNAPSHOT_SOURCES or window.contains(s.ts))
    ]
    rca_signals.extend(peak_per_series(prometheus_points, window))
    errors = list(result.errors)
    coverage = _registry_coverage(
        registered, exclude, result, settings, step_s, ended_ago_s, baseline, now
    )

    baseline_logs = ""
    window_logs = ""
    try:
        collected_logs = logs.collect_window(namespace, deployment, pod_selector, baseline, window, now)
    except Exception as exc:
        errors.append(f"logs: {exc}")
        coverage.append(SourceCoverage(source="logs", status="failed", detail=str(exc)))
    else:
        baseline_logs = collected_logs.baseline_text
        window_logs = collected_logs.window_text
        rca_signals.extend(collected_logs.signals)
        errors.extend(f"logs: {failure}" for failure in collected_logs.failures)
        coverage.append(_logs_coverage(collected_logs, settings))

    return WindowCollection(
        window=AnalysisWindow(
            start=window.start,
            end=window.end,
            baseline_start=baseline.start,
            baseline_end=baseline.end,
            step_s=step_s,
        ),
        rca_signals=rca_signals,
        timeline_signals=list(result.signals),
        baseline_logs=baseline_logs,
        window_logs=window_logs,
        coverage=coverage,
        errors=errors,
        succeeded=list(result.succeeded),
        degraded=bool(errors),
    )


def _registry_coverage(
    registered: list[str],
    exclude: frozenset[str],
    result: CollectionResult,
    settings: Settings,
    step_s: int,
    ended_ago_s: float,
    baseline: TimeWindow,
    now: datetime,
) -> list[SourceCoverage]:
    coverage: list[SourceCoverage] = []
    if "prometheus" not in registered:
        coverage.append(SourceCoverage(
            source="prometheus", status="skipped",
            detail="not reachable; set SIGNALPILOT_PROMETHEUS_URL",
        ))
    for name in sorted(registered):
        if name in exclude:
            coverage.append(SourceCoverage(
                source=name, status="skipped",
                detail=(
                    f"current-state source; window ended {ended_ago_s:.0f}s ago "
                    f"(tolerance {settings.snapshot_tolerance_s}s)"
                ),
            ))
        elif name in result.failed:
            detail = next((e for e in result.errors if e.startswith(f"{name}:")), "collector failed")
            coverage.append(SourceCoverage(source=name, status="failed", detail=detail))
        elif name == "prometheus":
            coverage.append(SourceCoverage(source=name, status="ok", detail=f"range query, step {step_s}s"))
        elif name == "events" and now - baseline.start > EVENT_RETENTION:
            hours = (now - baseline.start).total_seconds() / 3600
            coverage.append(SourceCoverage(
                source=name, status="partial",
                detail=f"baseline starts {hours:.1f}h ago; Kubernetes keeps events for about 1h by default",
            ))
        elif name in SNAPSHOT_SOURCES:
            coverage.append(SourceCoverage(source=name, status="ok", detail="current state at analysis time"))
        else:
            coverage.append(SourceCoverage(source=name, status="ok"))
    return coverage


def _logs_coverage(collected: WindowLogs, settings: Settings) -> SourceCoverage:
    notes: list[str] = []
    if collected.truncated:
        notes.append(f"hit the {settings.log_tail_lines}-line tail limit")
    if collected.failures:
        notes.append("could not read " + "; ".join(collected.failures))
    notes.append("only pods that still exist can be read")
    status: Literal["ok", "partial"] = "partial" if collected.truncated or collected.failures else "ok"
    return SourceCoverage(source="logs", status=status, detail="; ".join(notes))
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `pytest tests/unit/test_window_collect.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/signalpilot/analysis/window_collect.py src/signalpilot/config.py tests/unit/test_window_collect.py
git commit -m "feat(window): choose sources, reduce Prometheus to peaks, report coverage"
```

---

### Task 7: Pipeline window branch

**Files:**
- Modify: `src/signalpilot/analysis/options.py`, `src/signalpilot/analysis/pipeline.py`
- Test: `tests/unit/test_pipeline_window.py`

**Interfaces:**
- Consumes: Tasks 1, 2, 6.
- Produces: `AnalysisOptions.window: Optional[TimeWindow] = None`, `.baseline: Optional[TimeWindow] = None`, `.run_id: Optional[str] = None`. `AnalysisPipeline.run` returns an `Analysis` with `window`, `run_id` and `source_coverage` set when `options.window` is given. `options.baseline=None` means `default_baseline(window)`.

- [ ] **Step 1: Write the failing test**

```python
"""Pipeline window branch."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection
from signalpilot.config import get_settings
from signalpilot.models import (
    AnalysisWindow,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    SourceCoverage,
    Target,
)


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


WINDOW = TimeWindow(T(14), T(14, 30))
BASELINE = TimeWindow(T(13, 30), T(14))


def _cpu(ts: datetime, value: float) -> Signal:
    return Signal(
        ts=ts,
        source=SignalSource.PROMETHEUS,
        kind=SignalKind.CPU_THROTTLED,
        severity=Severity.HIGH if value > 0.3 else Severity.INFO,
        target=Target(kind="Pod", namespace="shop", name="api-1", container="app"),
        value=value,
        message=f"CPU throttle ratio: {value:.1%}",
    )


def test_window_analysis_carries_window_coverage_and_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    points = [_cpu(T(13, m), v) for m, v in ((35, 0.05), (40, 0.06), (45, 0.05), (50, 0.07))]
    points += [_cpu(T(14, m), v) for m, v in ((5, 0.5), (10, 0.6), (15, 0.55), (20, 0.58))]
    collected = WindowCollection(
        window=AnalysisWindow(
            start=WINDOW.start, end=WINDOW.end,
            baseline_start=BASELINE.start, baseline_end=BASELINE.end, step_s=15,
        ),
        rca_signals=[points[5]],
        timeline_signals=points,
        baseline_logs="",
        window_logs="",
        coverage=[SourceCoverage(source="prometheus", status="ok", detail="range query, step 15s")],
        errors=[],
        succeeded=["prometheus", "events"],
        degraded=False,
    )
    try:
        with (
            patch("kubernetes.config.load_incluster_config"),
            patch("kubernetes.config.load_kube_config"),
            patch("kubernetes.client.CoreV1Api"),
            patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector", return_value=MagicMock()),
            patch("signalpilot.collectors.registry.CollectorRegistry.register_defaults"),
            patch("signalpilot.analysis.window_collect.collect_for_window", return_value=collected) as collect,
            patch("signalpilot.topology.TopologyBuilder.build"),
        ):
            analysis = AnalysisPipeline().run(
                AnalysisOptions(namespace="shop", window=WINDOW, run_id="run-7", persist=False),
                quiet=True,
            )
    finally:
        get_settings.cache_clear()

    assert collect.call_args.args[2:4] == (WINDOW, BASELINE)
    assert analysis.window == collected.window
    assert analysis.run_id == "run-7"
    assert [c.source for c in analysis.source_coverage] == ["prometheus"]
    assert any(r.metric == "cpu_throttled" and r.is_regression for r in analysis.regressions)
    assert any(f.rule_id == "cpu_throttled" for f in analysis.findings)
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `pytest tests/unit/test_pipeline_window.py -q -p no:cacheprovider`
Expected: FAIL with `TypeError: AnalysisOptions.__init__() got an unexpected keyword argument 'window'`

- [ ] **Step 3: Extend `AnalysisOptions`**

Replace `src/signalpilot/analysis/options.py` with:

```python
"""Shared options for CLI and web analysis entry points."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from signalpilot.analysis.window import TimeWindow


@dataclass
class AnalysisOptions:
    namespace: str
    deployment: Optional[str] = None
    git_repo: Optional[str] = None
    deep_network: bool = False
    persist: bool = True
    run_ai: bool = False
    window: Optional[TimeWindow] = None
    baseline: Optional[TimeWindow] = None
    run_id: Optional[str] = None
```

- [ ] **Step 4: Add the window branch and the shared tail to the pipeline**

In `src/signalpilot/analysis/pipeline.py`:

1. Replace the imports at the top with:

```python
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Optional

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.config import get_settings
from signalpilot.models import Analysis

if TYPE_CHECKING:
    from signalpilot.config import Settings
    from signalpilot.kubernetes.pod_selector import PodSelector
    from signalpilot.models import (
        AnalysisWindow,
        DeployChange,
        LogCluster,
        RegressionWindow,
        Signal,
        SourceCoverage,
    )
    from signalpilot.timeline import SignalTimeline
    from signalpilot.topology import TopologyBuilder
```

2. In `_execute`, immediately after the nested `def collector_progress(...)` function and before `registry = CollectorRegistry(settings)`, insert:

```python
        if options.window is not None:
            return self._execute_window(
                options,
                output,
                quiet,
                on_progress,
                settings=settings,
                pod_selector=pod_selector,
                analysis_id=analysis_id,
                timeline=timeline,
                collector_progress=collector_progress,
                collection_errors=collection_errors,
            )

```

3. In `_execute`, replace everything from the `self._emit(` call with `phase="explain"` down to the final `return analysis` with:

```python
        return self._finish(
            options,
            output,
            quiet,
            on_progress,
            analysis_id=analysis_id,
            timeline=timeline,
            signals=signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=deploy_change,
            topology=topo,
            sources_used=registry.available_collector_names(),
            sources_succeeded=collection.succeeded,
            collection_errors=collection_errors,
            degraded=degraded,
        )
```

4. Remove the now-unused local imports from `_execute`: `RcaEngine`, `generate_narrative`, `generate_html_report`, `AnalysisStore` (they move into `_finish`).

5. Add these two methods to `AnalysisPipeline`, after `_execute`:

```python
    def _execute_window(
        self,
        options: AnalysisOptions,
        output: Optional[Path],
        quiet: bool,
        on_progress: Optional[ProgressCallback],
        *,
        settings: Settings,
        pod_selector: PodSelector,
        analysis_id: str,
        timeline: SignalTimeline,
        collector_progress: Callable[[str, int, int], None],
        collection_errors: list[str],
    ) -> Analysis:
        from signalpilot.analysis.logs import cluster_logs
        from signalpilot.analysis.window import default_baseline
        from signalpilot.analysis.window_collect import collect_for_window
        from signalpilot.collectors.deploy import get_deploy_change
        from signalpilot.collectors.logs import LogsCollector
        from signalpilot.collectors.registry import CollectorRegistry
        from signalpilot.detect.regression import detect_regressions
        from signalpilot.models import SourceCoverage
        from signalpilot.topology import TopologyBuilder

        assert options.window is not None
        window = options.window
        baseline = options.baseline or default_baseline(window)
        namespace = options.namespace
        deployment = options.deployment

        registry = CollectorRegistry(settings)
        registry.register_defaults(include_logs=False)
        self._emit(
            on_progress,
            phase="observe",
            step_id="collect",
            pct=10,
            label="Collecting signals for the window…",
        )
        collected = collect_for_window(
            namespace,
            deployment,
            window,
            baseline,
            settings=settings,
            pod_selector=pod_selector,
            registry=registry,
            logs=LogsCollector(settings, tail_lines=settings.log_tail_lines),
            now=datetime.now(timezone.utc),
            on_collector_done=collector_progress,
        )
        collection_errors.extend(collected.errors)
        coverage = list(collected.coverage)

        self._emit(
            on_progress,
            phase="correlate",
            step_id="logs",
            pct=50,
            label="Clustering window logs…",
        )
        log_clusters = (
            cluster_logs(
                collected.baseline_logs,
                collected.window_logs,
                max_clusters=settings.log_max_clusters,
            )
            if (collected.baseline_logs or collected.window_logs)
            else []
        )

        deploy_change = None
        if deployment:
            try:
                candidate = get_deploy_change(namespace, deployment, settings)
                deploy_time = None
                if candidate is not None:
                    deploy_time = candidate.deploy_time
                    if deploy_time.tzinfo is None:
                        deploy_time = deploy_time.replace(tzinfo=timezone.utc)
                if candidate is not None and deploy_time is not None and (
                    baseline.start <= deploy_time <= window.end
                ):
                    git_repo = options.git_repo or settings.resolve_git_repo(namespace, deployment)
                    if git_repo:
                        from signalpilot.collectors.git import enrich_deploy_change

                        candidate = enrich_deploy_change(
                            candidate,
                            git_repo,
                            pod_annotations=candidate.pod_annotations,
                            pod_labels=candidate.pod_labels,
                        )
                    deploy_change = candidate
                    coverage.append(SourceCoverage(
                        source="deploy", status="ok", detail=f"rollout at {deploy_time.isoformat()}"
                    ))
                else:
                    coverage.append(SourceCoverage(
                        source="deploy", status="skipped", detail="no rollout inside the window"
                    ))
            except Exception as exc:
                collection_errors.append(f"deploy diff: {exc}")
                coverage.append(SourceCoverage(source="deploy", status="failed", detail=str(exc)))
                logger.warning("Deploy change detection failed: %s", exc)

        self._emit(
            on_progress,
            phase="correlate",
            step_id="regress",
            pct=62,
            label="Comparing the window with its baseline…",
        )
        topo = TopologyBuilder(settings)
        try:
            topo.build(namespace)
        except Exception as exc:
            collection_errors.append(f"topology: {exc}")
            logger.warning("Topology build failed: %s", exc)

        timeline.add(collected.timeline_signals)
        before = timeline.signals(since=baseline.start, until=baseline.end - timedelta(microseconds=1))
        after = timeline.signals(since=window.start, until=window.end)
        regressions = detect_regressions(before, after)

        return self._finish(
            options,
            output,
            quiet,
            on_progress,
            analysis_id=analysis_id,
            timeline=timeline,
            signals=collected.rca_signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=deploy_change,
            topology=topo,
            sources_used=[c.source for c in coverage if c.status != "skipped"],
            sources_succeeded=collected.succeeded,
            collection_errors=collection_errors,
            degraded=collected.degraded,
            window=collected.window,
            coverage=coverage,
        )

    def _finish(
        self,
        options: AnalysisOptions,
        output: Optional[Path],
        quiet: bool,
        on_progress: Optional[ProgressCallback],
        *,
        analysis_id: str,
        timeline: SignalTimeline,
        signals: list[Signal],
        log_clusters: list[LogCluster],
        regressions: list[RegressionWindow],
        deploy_change: Optional[DeployChange],
        topology: TopologyBuilder,
        sources_used: list[str],
        sources_succeeded: list[str],
        collection_errors: list[str],
        degraded: bool,
        window: Optional[AnalysisWindow] = None,
        coverage: Optional[list[SourceCoverage]] = None,
    ) -> Analysis:
        from signalpilot.narrate.template import generate_narrative
        from signalpilot.rca.engine import RcaEngine
        from signalpilot.report.html import generate_html_report
        from signalpilot.storage.analysis_store import AnalysisStore

        self._emit(
            on_progress,
            phase="explain",
            step_id="rca",
            pct=75,
            label="Running RCA engine…",
        )

        engine = RcaEngine()
        analysis = engine.analyze(
            namespace=options.namespace,
            signals=signals,
            log_clusters=log_clusters,
            regressions=regressions,
            deploy_change=deploy_change,
            topology=topology,
            deployment=options.deployment,
            sources_used=sources_used,
            sources_succeeded=sources_succeeded,
            collection_errors=collection_errors,
            degraded=degraded,
            analysis_id=analysis_id,
        )
        analysis = analysis.model_copy(
            update={
                "run_id": options.run_id,
                "window": window,
                "source_coverage": coverage or [],
            }
        )

        narrative = generate_narrative(analysis)
        analysis = analysis.model_copy(update={"narrative": narrative})

        if options.run_ai:
            from signalpilot.narrate.llm import polish_narrative

            analysis = analysis.model_copy(
                update={
                    "narrative": polish_narrative(analysis),
                    "ai_polished": True,
                }
            )

        self._emit(
            on_progress,
            phase="deliver",
            step_id="render",
            pct=90,
            label="Rendering report…",
        )

        html = generate_html_report(analysis)
        timeline_path = timeline.persist()

        self._emit(
            on_progress,
            phase="deliver",
            step_id="save",
            pct=95,
            label="Saving report…",
        )

        if options.persist:
            AnalysisStore().save(analysis, html, timeline_path)

        if output:
            output.write_text(html, encoding="utf-8")
            if not quiet:
                from rich.console import Console

                Console().print(f"[green]Report written to {output}[/green]")

        if degraded and not quiet:
            from rich.console import Console

            Console().print(
                "[yellow]Analysis completed in degraded mode — some collectors failed.[/yellow]"
            )

        self._emit(
            on_progress,
            phase="deliver",
            step_id="complete",
            pct=100,
            label="Analysis complete",
        )

        return analysis
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `pytest tests/unit/test_pipeline_window.py tests/unit/test_pipeline.py tests/unit/test_batch.py tests/unit/test_web_runner.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 6: Run the full suite and lint**

Run: `pytest tests/unit -q -p no:cacheprovider && ruff check src tests`
Expected: all pass; ruff reports no errors

- [ ] **Step 7: Commit**

```bash
git add src/signalpilot/analysis tests/unit/test_pipeline_window.py
git commit -m "feat(pipeline): analyse an arbitrary window against its baseline"
```

---

### Task 8: CLI flags and the JSON envelope

**Files:**
- Create: `src/signalpilot/report/json_envelope.py`
- Modify: `src/signalpilot/cli.py`
- Test: `tests/unit/test_json_envelope.py`, `tests/unit/test_cli_window.py`

**Interfaces:**
- Consumes: Tasks 1, 2, 7.
- Produces: `SCHEMA_ID = "perfsage.signalpilot.analysis/1.0"`; `to_envelope(analysis: Analysis) -> dict[str, Any]`. CLI: `analyze` and `gate` accept `--window`, `--baseline-window`, `--run-id`, `--format text|json`.

- [ ] **Step 1: Write the failing tests**

`tests/unit/test_json_envelope.py`:

```python
"""Versioned JSON envelope."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import signalpilot
from signalpilot.models import Analysis
from signalpilot.report.json_envelope import SCHEMA_ID, to_envelope


def test_envelope_has_schema_version_and_analysis() -> None:
    analysis = Analysis(
        id="a1", ts=datetime(2026, 12, 22, 14, tzinfo=timezone.utc), namespace="shop",
        deploy_change=None, run_id="run-7",
    )
    envelope = to_envelope(analysis)
    assert envelope["schema"] == SCHEMA_ID == "perfsage.signalpilot.analysis/1.0"
    assert envelope["signalpilot_version"] == signalpilot.__version__
    assert envelope["analysis"]["run_id"] == "run-7"
    json.dumps(envelope)
```

`tests/unit/test_cli_window.py`:

```python
"""CLI window flags and JSON output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional
from unittest.mock import patch

from typer.testing import CliRunner

from signalpilot.cli import app
from signalpilot.models import Analysis, Finding, Severity, Target

runner = CliRunner()
T = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)


def _analysis(findings: Optional[list[Finding]] = None) -> Analysis:
    return Analysis(id="a1", ts=T, namespace="shop", deploy_change=None, findings=findings or [])


class TestWindowFlags:
    def test_bad_window_is_a_usage_error(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--window", "yesterday..now"])
        assert result.exit_code == 2
        assert "--window" in result.output

    def test_baseline_needs_window(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--baseline-window", "now-2h..now-1h"])
        assert result.exit_code == 2

    def test_run_id_needs_window(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--run-id", "run-7"])
        assert result.exit_code == 2

    def test_window_with_all_deployments_is_rejected(self) -> None:
        with patch("signalpilot.analysis.batch.run_all_deployments") as batch:
            result = runner.invoke(app, ["analyze", "shop", "-a", "--window", "now-30m..now"])
        assert result.exit_code == 2
        batch.assert_not_called()

    def test_unknown_format_is_rejected(self) -> None:
        result = runner.invoke(app, ["analyze", "shop", "--format", "xml"])
        assert result.exit_code == 2


class TestJsonOutput:
    def test_analyze_json_stdout_is_only_the_envelope(self) -> None:
        with patch("signalpilot.cli._run_analysis", return_value=_analysis()) as run:
            result = runner.invoke(app, [
                "analyze", "shop", "-d", "api", "--window", "now-30m..now",
                "--run-id", "run-7", "--format", "json",
            ])
        assert result.exit_code == 0, result.output
        body = json.loads(result.stdout)
        assert body["schema"] == "perfsage.signalpilot.analysis/1.0"
        assert body["analysis"]["namespace"] == "shop"
        options = run.call_args.args[0]
        assert options.window.duration_s == 1800
        assert options.baseline.end == options.window.start
        assert options.run_id == "run-7"
        assert run.call_args.args[2] is True

    def test_analyze_json_error_goes_to_stderr(self) -> None:
        with patch("signalpilot.cli._run_analysis", side_effect=RuntimeError("window needs Prometheus")):
            result = runner.invoke(app, ["analyze", "shop", "--window", "now-3h..now-2h", "--format", "json"])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "needs Prometheus" in result.stderr

    def test_gate_json_fails_on_high_finding(self) -> None:
        finding = Finding(
            id="f1", title="CPU throttling", severity=Severity.HIGH, confidence=0.9,
            blast_radius=0.0, target=Target(kind="Pod", namespace="shop", name="api-1"),
            explanation="x",
        )
        with patch("signalpilot.cli._run_analysis", return_value=_analysis([finding])):
            result = runner.invoke(app, ["gate", "shop", "--window", "now-30m..now", "--format", "json"])
        assert result.exit_code == 1
        assert json.loads(result.stdout)["analysis"]["findings"][0]["severity"] == "high"
        assert "Gate FAILED" in result.stderr
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_json_envelope.py tests/unit/test_cli_window.py -q -p no:cacheprovider`
Expected: FAIL (`No module named 'signalpilot.report.json_envelope'`; CLI rejects unknown option `--window`)

- [ ] **Step 3: Create `src/signalpilot/report/json_envelope.py`**

```python
"""Versioned JSON envelope: the stable output contract for integrations."""

from __future__ import annotations

from typing import Any

from signalpilot import __version__
from signalpilot.models import Analysis

SCHEMA_ID = "perfsage.signalpilot.analysis/1.0"


def to_envelope(analysis: Analysis) -> dict[str, Any]:
    """Wrap *analysis* with the schema id and the SignalPilot version."""
    return {
        "schema": SCHEMA_ID,
        "signalpilot_version": __version__,
        "analysis": analysis.model_dump(mode="json"),
    }
```

- [ ] **Step 4: Update `src/signalpilot/cli.py`**

1. Imports: change `from datetime import datetime` to `from datetime import datetime, timezone`, add `import json` next to `import logging`, and add

```python
from signalpilot.analysis.window import (
    TimeWindow,
    WindowError,
    default_baseline,
    parse_window,
    validate_baseline,
)
from signalpilot.report.json_envelope import to_envelope
```

2. Below `console = Console()` add:

```python
err_console = Console(stderr=True)

_WINDOW_HELP = (
    "Analyse START..END instead of the latest deploy "
    "(RFC 3339 with offset, epoch s/ms, now, now-30m)"
)
_BASELINE_HELP = "Baseline START..END (default: the same length just before --window)"
_RUN_ID_HELP = "Load-test run id recorded on the analysis (needs --window)"
_FORMAT_HELP = "Output format: text (default) or json (versioned envelope on stdout)"


def _json_mode(output_format: str) -> bool:
    if output_format not in ("text", "json"):
        raise typer.BadParameter(f"'{output_format}' is not one of: text, json", param_hint="--format")
    return output_format == "json"


def _window_options(
    window: Optional[str], baseline_window: Optional[str], run_id: Optional[str]
) -> tuple[Optional[TimeWindow], Optional[TimeWindow]]:
    if window is None:
        if baseline_window is not None or run_id is not None:
            raise typer.BadParameter(
                "--baseline-window and --run-id need --window", param_hint="--window"
            )
        return None, None
    now = datetime.now(timezone.utc)
    try:
        parsed = parse_window(window, now)
    except WindowError as exc:
        raise typer.BadParameter(str(exc), param_hint="--window") from exc
    if baseline_window is None:
        return parsed, default_baseline(parsed)
    try:
        baseline = parse_window(baseline_window, now)
        validate_baseline(baseline, parsed)
    except WindowError as exc:
        raise typer.BadParameter(str(exc), param_hint="--baseline-window") from exc
    return parsed, baseline


def _run_or_exit(
    options: AnalysisOptions,
    output: Optional[Path],
    *,
    pipeline_quiet: bool,
    show_errors: bool,
    json_mode: bool,
) -> Analysis:
    try:
        return _run_analysis(options, output, pipeline_quiet or json_mode)
    except (ValueError, RuntimeError) as exc:
        if json_mode:
            err_console.print(str(exc), markup=False)
        elif show_errors:
            console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc


def _run_batch_or_exit(
    options: AnalysisOptions, output: Optional[Path], *, quiet: bool, json_mode: bool
) -> Analysis:
    from signalpilot.analysis.batch import run_all_deployments

    try:
        analysis = run_all_deployments(options)
    except ValueError as exc:
        if json_mode:
            err_console.print(str(exc), markup=False)
        elif not quiet:
            console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    if output:
        from signalpilot.report.html import generate_html_report

        generate_html_report(analysis, output_path=output)
        if not quiet and not json_mode:
            console.print(f"[green]Report written to {output}[/green]")
    return analysis


def _deliver(
    analysis: Analysis,
    *,
    json_out: Optional[Path],
    quiet: bool,
    json_mode: bool,
    slack: bool,
    gate: bool,
) -> None:
    settings = get_settings()
    if json_out:
        json_out.write_text(analysis.model_dump_json(indent=2))
    if json_mode:
        typer.echo(json.dumps(to_envelope(analysis)))
    elif not quiet:
        _print_analysis(analysis)
    if slack and settings.slack_webhook_url:
        from signalpilot.integrations.slack import send_slack_alert

        send_slack_alert(analysis, settings.slack_webhook_url)
    if gate:
        from signalpilot.integrations.gate import gate_check

        out = err_console if json_mode else console
        threshold = settings.gate_severity_threshold
        if analysis.degraded:
            out.print("[red]Gate FAILED: analysis ran in degraded mode[/red]")
            raise typer.Exit(1)
        if not gate_check(analysis, threshold):
            out.print(f"[red]Gate FAILED: findings at or above {threshold.value}[/red]")
            raise typer.Exit(1)
```

3. Replace the whole `analyze` command with:

```python
@app.command()
def analyze(
    namespace: str = typer.Argument(..., help="Kubernetes namespace to analyze"),
    deployment: Optional[str] = typer.Option(
        None, "--deployment", "-d", help="Specific deployment name"
    ),
    all_deployments: bool = typer.Option(
        False,
        "--all-deployments",
        "-a",
        help="Analyze every deployment in the namespace (merged report)",
    ),
    git_repo: Optional[str] = typer.Option(
        None, "--git-repo", "-g", help="App git repo URL or local path for code correlation"
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write HTML report to this path"
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json-out", help="Write JSON analysis dump to this path"
    ),
    deep_network: bool = typer.Option(
        False, "--deep-network", help="Enable packet-level network analysis"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output"),
    gate: bool = typer.Option(False, "--gate", help="Exit non-zero if findings above threshold"),
    slack: bool = typer.Option(False, "--slack", help="Send Slack alert if webhook configured"),
    ai: bool = typer.Option(
        False, "--ai", help="Run LLM narrative polish after deterministic analysis (phase 2)"
    ),
    window: Optional[str] = typer.Option(None, "--window", help=_WINDOW_HELP),
    baseline_window: Optional[str] = typer.Option(None, "--baseline-window", help=_BASELINE_HELP),
    run_id: Optional[str] = typer.Option(None, "--run-id", help=_RUN_ID_HELP),
    output_format: str = typer.Option("text", "--format", help=_FORMAT_HELP),
) -> None:
    """Run full RCA analysis on a namespace."""
    json_mode = _json_mode(output_format)
    analysis_window, baseline = _window_options(window, baseline_window, run_id)
    if all_deployments:
        if analysis_window is not None:
            raise typer.BadParameter(
                "window analysis of all deployments is not supported in 1.1", param_hint="--window"
            )
        options = AnalysisOptions(
            namespace=namespace, git_repo=git_repo, deep_network=deep_network, run_ai=ai
        )
        analysis = _run_batch_or_exit(options, output, quiet=quiet, json_mode=json_mode)
    else:
        options = AnalysisOptions(
            namespace=namespace,
            deployment=deployment,
            git_repo=git_repo,
            deep_network=deep_network,
            run_ai=ai,
            window=analysis_window,
            baseline=baseline,
            run_id=run_id,
        )
        analysis = _run_or_exit(
            options, output, pipeline_quiet=quiet, show_errors=not quiet, json_mode=json_mode
        )
    _deliver(analysis, json_out=json_out, quiet=quiet, json_mode=json_mode, slack=slack, gate=gate)
```

4. Replace the whole `gate` command with:

```python
@app.command()
def gate(
    namespace: str = typer.Argument(..., help="Namespace to check"),
    deployment: Optional[str] = typer.Option(None, "--deployment", "-d"),
    threshold: str = typer.Option(
        "high",
        "--threshold",
        "-t",
        help="Severity threshold: critical/high/medium/low",
    ),
    junit_xml: Optional[Path] = typer.Option(
        None, "--junit-xml", help="Write JUnit XML to this path"
    ),
    markdown: Optional[Path] = typer.Option(
        None, "--markdown", help="Write Markdown summary to this path"
    ),
    window: Optional[str] = typer.Option(None, "--window", help=_WINDOW_HELP),
    baseline_window: Optional[str] = typer.Option(None, "--baseline-window", help=_BASELINE_HELP),
    run_id: Optional[str] = typer.Option(None, "--run-id", help=_RUN_ID_HELP),
    output_format: str = typer.Option("text", "--format", help=_FORMAT_HELP),
) -> None:
    """CI/CD gate: exit 1 if findings at or above threshold severity."""
    try:
        sev_threshold = Severity(threshold)
    except ValueError:
        console.print(
            f"[red]Invalid threshold '{threshold}'. Use: critical/high/medium/low/info[/red]"
        )
        raise typer.Exit(2)

    json_mode = _json_mode(output_format)
    analysis_window, baseline = _window_options(window, baseline_window, run_id)
    options = AnalysisOptions(
        namespace=namespace,
        deployment=deployment,
        window=analysis_window,
        baseline=baseline,
        run_id=run_id,
    )
    analysis = _run_or_exit(options, None, pipeline_quiet=True, show_errors=True, json_mode=json_mode)

    from signalpilot.integrations.gate import (
        gate_check,
        generate_junit_xml,
        generate_markdown_summary,
    )

    if junit_xml:
        generate_junit_xml(analysis, junit_xml)
    md_summary = generate_markdown_summary(analysis)
    if markdown:
        markdown.write_text(md_summary)

    passed = gate_check(analysis, sev_threshold) and not analysis.degraded
    out = err_console if json_mode else console
    if json_mode:
        typer.echo(json.dumps(to_envelope(analysis)))
    out.print(md_summary)

    if not passed:
        reason = "degraded collection" if analysis.degraded else f"{threshold.upper()}+ findings"
        out.print(f"[red bold]❌ Gate FAILED[/red bold]: {reason}")
        raise typer.Exit(1)
    out.print("[green bold]✅ Gate PASSED[/green bold]")
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `pytest tests/unit/test_json_envelope.py tests/unit/test_cli_window.py tests/unit/test_cli.py tests/unit/test_gate.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 6: Full suite and lint**

Run: `pytest tests/unit -q -p no:cacheprovider && ruff check src tests`
Expected: all pass; ruff reports no errors

- [ ] **Step 7: Commit**

```bash
git add src/signalpilot/cli.py src/signalpilot/report/json_envelope.py tests/unit/test_json_envelope.py tests/unit/test_cli_window.py
git commit -m "feat(cli): --window, --baseline-window, --run-id and --format json"
```

---

### Task 9: Window banner and coverage in the HTML report

**Files:**
- Modify: `src/signalpilot/report/templates/report.html.j2`
- Test: `tests/unit/test_html_report_window.py`

**Interfaces:**
- Consumes: `Analysis.window`, `Analysis.run_id`, `Analysis.source_coverage` (Task 2); `generate_html_report(analysis) -> str` (existing).

- [ ] **Step 1: Write the failing tests**

```python
"""HTML report shows the analysis window and source coverage."""

from __future__ import annotations

from datetime import datetime, timezone

from signalpilot.models import Analysis, AnalysisWindow, SourceCoverage
from signalpilot.report.html import generate_html_report

T = datetime(2026, 12, 22, 14, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 22, 14, 30, tzinfo=timezone.utc)


def test_window_banner_and_coverage_rendered() -> None:
    analysis = Analysis(
        id="a1", ts=T2, namespace="shop", deploy_change=None, run_id="run-7",
        window=AnalysisWindow(start=T, end=T2, baseline_start=T, baseline_end=T, step_s=15),
        source_coverage=[
            SourceCoverage(source="prometheus", status="ok", detail="range query, step 15s"),
            SourceCoverage(source="kube_api", status="skipped", detail="current-state source"),
        ],
    )
    html = generate_html_report(analysis)
    assert "Analysis Window" in html
    assert "2026-12-22 14:00:00" in html
    assert "run-7" in html
    assert "range query, step 15s" in html
    assert "Kube API" in html


def test_no_banner_without_window() -> None:
    html = generate_html_report(Analysis(id="a1", ts=T, namespace="shop", deploy_change=None))
    assert "Analysis Window" not in html
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `pytest tests/unit/test_html_report_window.py -q -p no:cacheprovider`
Expected: FAIL on `assert "Analysis Window" in html`

- [ ] **Step 3: Update the template**

In `src/signalpilot/report/templates/report.html.j2`, insert immediately before the line `/* ── NARRATIVE ──` in the `<style>` block:

```css
/* ── WINDOW COVERAGE ───────────────────────────────────────────────────── */
.coverage-table { width: 100%; border-collapse: collapse; font-size: .85rem; margin-top: .5rem; }
.coverage-table th, .coverage-table td { text-align: left; padding: .35rem .5rem; border-bottom: 1px solid var(--border); }

```

Then insert immediately before the line `  {# Executive summary — structured, scannable (not a wall of text) #}`:

```jinja
  {% if analysis.window %}
  <div class="section-heading" id="window">🕒 Analysis Window</div>
  <div class="summary-panel">
    <div class="summary-panel-header">
      {{ analysis.window.start.strftime('%Y-%m-%d %H:%M:%S') }} → {{ analysis.window.end.strftime('%Y-%m-%d %H:%M:%S') }} UTC
      · baseline {{ analysis.window.baseline_start.strftime('%H:%M:%S') }} → {{ analysis.window.baseline_end.strftime('%H:%M:%S') }}
      · step {{ analysis.window.step_s }}s{% if analysis.run_id %} · run {{ analysis.run_id }}{% endif %}
    </div>
    <table class="coverage-table">
      <tr><th>Source</th><th>Coverage</th><th>Detail</th></tr>
      {% for c in analysis.source_coverage %}
      <tr><td>{{ c.source | source_label }}</td><td>{{ c.status }}</td><td>{{ c.detail }}</td></tr>
      {% endfor %}
    </table>
  </div>
  {% endif %}

```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `pytest tests/unit/test_html_report_window.py tests/unit/test_html_report.py -q -p no:cacheprovider`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/signalpilot/report/templates/report.html.j2 tests/unit/test_html_report_window.py
git commit -m "feat(report): show analysis window and source coverage"
```

---

### Task 10: Version 1.1.0 and documentation

**Files:**
- Modify: `pyproject.toml` (`version = "1.1.0"`), `src/signalpilot/__init__.py` (`__version__ = "1.1.0"`), `src/signalpilot/web/app.py:875` (`version=__version__`), `CHANGELOG.md`, `README.md`
- Create: `docs/JSON_OUTPUT.md`
- Test: `tests/unit/test_version.py`

- [ ] **Step 1: Write the failing test**

```python
"""Package and PyPI metadata report the same version."""

from __future__ import annotations

import tomllib
from pathlib import Path

import signalpilot


def test_versions_agree() -> None:
    pyproject = tomllib.loads((Path(__file__).parents[2] / "pyproject.toml").read_text())
    assert signalpilot.__version__ == "1.1.0"
    assert pyproject["project"]["version"] == signalpilot.__version__
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `pytest tests/unit/test_version.py -q -p no:cacheprovider`
Expected: FAIL (`'1.0.0' == '1.1.0'`)

- [ ] **Step 3: Bump versions**

- `pyproject.toml`: `version = "1.1.0"`
- `src/signalpilot/__init__.py`: `__version__ = "1.1.0"`
- `src/signalpilot/web/app.py`: add `from signalpilot import __version__` to the imports and change `FastAPI(title="SignalPilot Dashboard", version="1.0.0")` to `FastAPI(title="SignalPilot Dashboard", version=__version__)`

- [ ] **Step 4: Write `docs/JSON_OUTPUT.md`**

````markdown
# JSON output (`--format json`)

`signalpilot analyze … --format json` and `signalpilot gate … --format json` print exactly one JSON document on stdout. Everything meant for humans (progress, the gate summary, errors) goes to stderr.

| Exit code | Meaning |
|---|---|
| 0 | Analysis completed (and, for `gate`, the gate passed) |
| 1 | Analysis failed, or the gate failed; reason on stderr |
| 2 | Invalid flags (for example an unparseable `--window`) |

## Envelope

```json
{
  "schema": "perfsage.signalpilot.analysis/1.0",
  "signalpilot_version": "1.1.0",
  "analysis": { "…": "the Analysis model" }
}
```

`schema` changes only when a field is removed or changes meaning. New fields can appear in any 1.x release; ignore fields you don't know.

## Fields integrations use

| Path | Type | Notes |
|---|---|---|
| `analysis.findings[]` | list | `id`, `title`, `severity` (`critical/high/medium/low/info`), `confidence` 0–1, `target` {`kind`, `namespace`, `name`, `container`}, `evidence[]`, `explanation`, `fixes[]` {`description`, `kind`, `kubectl_snippet`, …}, `rule_id` |
| `analysis.regressions[]` | list | `metric`, `before_mean`, `after_mean`, `pct_change`, `z_score`, `is_regression` (baseline vs window) |
| `analysis.window` | object or null | `start`, `end`, `baseline_start`, `baseline_end` (RFC 3339 UTC), `step_s` |
| `analysis.run_id` | string or null | Value of `--run-id` |
| `analysis.source_coverage[]` | list | `source`, `status` (`ok/partial/skipped/failed`), `detail` |
| `analysis.degraded` | bool | A source failed; `gate` fails on degraded analyses |
| `analysis.collection_errors[]` | list | Human-readable reasons |

## Example

```bash
signalpilot analyze shop -d checkout \
  --window 2026-12-22T14:00:00Z..2026-12-22T14:30:00Z \
  --run-id 01JG3K7 --format json > signalpilot.json
```
````

- [ ] **Step 5: Add a README section**

In `README.md`, insert after the `### Ship it in CI` block (before `### More commands you’ll actually use`):

````markdown
### Analyse a load-test window

Point SignalPilot at the minutes your load test ran. It compares them with the same length of time just before, and tells you which sources could see that window:

```bash
signalpilot analyze shop -d checkout --window 2026-12-22T14:00:00Z..2026-12-22T14:30:00Z
signalpilot analyze shop --window now-30m..now --format json        # machine-readable, for CI and tools
signalpilot gate shop -d checkout --window now-30m..now --junit-xml sp.xml
```

Times can be RFC 3339 with an offset, epoch seconds or milliseconds, `now`, or `now-30m`. Windows that ended more than 5 minutes ago need Prometheus. The JSON contract is documented in [`docs/JSON_OUTPUT.md`](docs/JSON_OUTPUT.md).
````

- [ ] **Step 6: Add the CHANGELOG entry**

Insert above `## [1.0.0] - 2026-06-17` in `CHANGELOG.md`:

```markdown
## [1.1.0] - 2027-01

### Added

- **Window analysis.** `signalpilot analyze` and `signalpilot gate` accept `--window START..END`, `--baseline-window` and `--run-id`. Analyse a load test, an alert or an incident instead of only the latest deploy. Each analysis reports which sources could see the window (`source_coverage`).
- **`--format json`.** A versioned envelope (`perfsage.signalpilot.analysis/1.0`) on stdout for CI and integrations; see `docs/JSON_OUTPUT.md`.
- Shared analysis pipeline for the CLI and the web dashboard, with SQLite-backed persistent reports, settings and live progress.
- `signalpilot size` sizing recommendations, and batch analysis of every deployment in a namespace (`--all-deployments`).
- Standalone `kubectl-signalpilot` binaries and a krew manifest.

### Fixed

- **Prometheus signals were never collected.** The collector read `result` from the wrong level of the API response, so p95/p99 latency, error rate, CPU throttling and memory from Prometheus were always empty.
- CPU throttle ratio now divides throttled CFS periods by all periods (1.0 divided throttled seconds by periods).
- HTTP error rate is aggregated per pod, so the 5xx / total division returns data.

### Changed

- A Prometheus query failure now raises a clear error and marks the analysis as degraded instead of being ignored. `signalpilot gate` fails on degraded analyses, as it already did for other sources.

[1.1.0]: https://github.com/perfsage/signalpilot/releases/tag/v1.1.0
```

- [ ] **Step 7: Run the test and the full suite**

Run: `pytest tests/unit -q -p no:cacheprovider && ruff check src tests`
Expected: all pass; ruff reports no errors

- [ ] **Step 8: Commit**

```bash
git add pyproject.toml src/signalpilot/__init__.py src/signalpilot/web/app.py CHANGELOG.md README.md docs/JSON_OUTPUT.md tests/unit/test_version.py
git commit -m "docs: window analysis, JSON contract and 1.1.0 changelog"
```

---

### Task 11: Release verification (owner confirms the tag)

**Files:** none changed.

- [ ] **Step 1: Full verification**

Run:

```bash
source .venv/bin/activate
pytest tests/unit -q -p no:cacheprovider
ruff check src tests
python -m build
pip install --force-reinstall dist/perfsage_signalpilot-1.1.0-py3-none-any.whl
signalpilot analyze --help | grep -- --window
```

Expected: tests pass, ruff clean, the wheel builds and installs, and `--window` appears in help.

- [ ] **Step 2: Live check (when the local K3s cluster with Prometheus is running)**

Run:

```bash
kubectl get ns signalpilot-test
bash scripts/reset_scenarios.sh
signalpilot analyze signalpilot-test --window now-15m..now --format json | python -c "import json,sys; a=json.load(sys.stdin)['analysis']; print({c['source']: c['status'] for c in a['source_coverage']}); print(len(a['regressions']), 'regressions')"
```

Expected: `prometheus` coverage is `ok` and at least one regression is reported for a scenario that changes CPU or memory. If the cluster is not running, record that the live check was skipped.

- [ ] **Step 3: Ask the owner to confirm, then tag**

Pushing the tag publishes to PyPI, GitHub Releases and the krew manifest. Only after explicit confirmation:

```bash
git tag v1.1.0
git push origin main --tags
```

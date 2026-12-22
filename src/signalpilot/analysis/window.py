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
_RELATIVE_RE = re.compile(r"^now(?:-([0-9]+)([smhd]))?$")
_EPOCH_RE = re.compile(r"[0-9]+")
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
    try:
        return _parse_time(raw, now)
    except WindowError:
        raise
    except (ValueError, OverflowError, OSError) as exc:
        raise WindowError(f"'{raw}' is outside the supported time range: {exc}") from exc


def _parse_time(raw: str, now: datetime) -> datetime:
    relative = _RELATIVE_RE.match(raw)
    if relative:
        amount, unit = relative.groups()
        if amount is None:
            return now
        return now - timedelta(seconds=int(amount) * _UNIT_SECONDS[unit])
    if _EPOCH_RE.fullmatch(raw):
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
    try:
        start = window.start - (window.end - window.start)
    except OverflowError as exc:
        raise WindowError(
            f"no default baseline fits before {window.start.isoformat()}: {exc}"
        ) from exc
    return TimeWindow(start=start, end=window.start)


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

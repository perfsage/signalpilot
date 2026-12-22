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

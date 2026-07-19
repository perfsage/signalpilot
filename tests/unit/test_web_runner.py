"""Unit tests for web AnalysisRunner."""

from __future__ import annotations

import threading
import time

import pytest

from signalpilot.web.analysis_runner import AnalysisRunner


class TestAnalysisRunner:
    def test_semaphore_released_after_success(self) -> None:
        sem = threading.Semaphore(1)
        runner = AnalysisRunner(sem)

        runner.run(lambda: "ok", timeout_s=5.0)

        assert sem.acquire(blocking=False)

    def test_semaphore_released_after_timeout(self) -> None:
        sem = threading.Semaphore(1)
        runner = AnalysisRunner(sem)

        with pytest.raises(TimeoutError):
            runner.run(lambda: time.sleep(10), timeout_s=0.2)

        assert sem.acquire(blocking=False)

    def test_progress_events_forwarded(self) -> None:
        sem = threading.Semaphore(1)
        runner = AnalysisRunner(sem)
        seen: list[dict] = []

        def work(**kwargs):
            kwargs["on_progress"]({"phase": "observe", "pct": 25, "step_id": "collect"})

        runner.run(work, timeout_s=5.0, on_progress=seen.append)
        assert seen and seen[0]["phase"] == "observe"

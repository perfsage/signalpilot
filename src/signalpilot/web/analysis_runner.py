"""Managed analysis execution for the web dashboard."""

from __future__ import annotations

import threading
from typing import Any, Callable, Optional


class AnalysisRunner:
    """Runs blocking analysis work on a thread with timeout and semaphore safety."""

    def __init__(self, semaphore: threading.Semaphore) -> None:
        self._sem = semaphore

    def run(
        self,
        fn: Callable[..., Any],
        *,
        timeout_s: float,
        on_progress: Optional[Callable[[dict], None]] = None,
        acquire_sem: bool = True,
    ) -> Any:
        acquired = False
        if acquire_sem:
            if not self._sem.acquire(blocking=False):
                raise RuntimeError("Too many analyses running. Please retry shortly.")
            acquired = True

        result: dict[str, Any] = {}
        cancel = threading.Event()

        def _target() -> None:
            try:
                if on_progress is not None:
                    result["value"] = fn(on_progress=on_progress, cancel_event=cancel)
                else:
                    result["value"] = fn()
            except Exception as exc:  # noqa: BLE001
                result["error"] = exc

        thread = threading.Thread(target=_target, daemon=True)
        thread.start()
        thread.join(timeout=timeout_s)

        try:
            if thread.is_alive():
                cancel.set()
                raise TimeoutError(f"Analysis timed out after {int(timeout_s)} seconds.")
            if "error" in result:
                raise result["error"]
            return result.get("value")
        finally:
            if acquired:
                self._sem.release()

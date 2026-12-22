"""Where the MCP tools get collector output: the live cluster or a directory of recordings."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Protocol

from signalpilot.analysis.recording import Recording, RecordingError, read_recording
from signalpilot.analysis.window import TimeWindow
from signalpilot.collectors.deploy import Rollout

DEFAULT_LOOKBACK = timedelta(hours=1)
_MATCH_TOLERANCE = timedelta(seconds=1)


class ToolInputError(ValueError):
    """The agent asked for something that cannot be answered; the message says why."""


class Source(Protocol):
    label: str

    def now(self) -> datetime: ...

    def collect(
        self,
        namespace: str,
        deployment: Optional[str],
        window: Optional[TimeWindow],
        baseline: Optional[TimeWindow],
    ) -> Recording:
        """Collector output for *window* (the source's default window when None)."""
        ...

    def rollouts(self, namespace: str, since: datetime, until: datetime) -> list[Rollout]: ...


class LiveSource:
    """Reads the cluster from kubeconfig; collections run one at a time."""

    label = "live"

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def collect(
        self,
        namespace: str,
        deployment: Optional[str],
        window: Optional[TimeWindow],
        baseline: Optional[TimeWindow],
    ) -> Recording:
        from signalpilot.analysis.options import AnalysisOptions
        from signalpilot.analysis.pipeline import AnalysisPipeline

        if window is None:
            now = self.now()
            window = TimeWindow(now - DEFAULT_LOOKBACK, now)
        options = AnalysisOptions(
            namespace=namespace, deployment=deployment, window=window, baseline=baseline, persist=False
        )
        with self._lock:
            return AnalysisPipeline().collect(options, quiet=True)

    def rollouts(self, namespace: str, since: datetime, until: datetime) -> list[Rollout]:
        from signalpilot.collectors.deploy import list_rollouts
        from signalpilot.config import get_settings

        with self._lock:
            return list_rollouts(namespace, since, until, get_settings())


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _same(a: datetime, b: datetime) -> bool:
    return abs(a - b) <= _MATCH_TOLERANCE


class ReplaySource:
    """Answers from the recordings (``*.json``, ``*.json.gz``) in a directory, offline."""

    label = "replay"

    def __init__(self, directory: Path) -> None:
        if not directory.is_dir():
            raise ToolInputError(f"replay directory {directory} does not exist")
        paths = sorted([*directory.glob("*.json"), *directory.glob("*.json.gz")])
        recordings: list[Recording] = []
        for path in paths:
            try:
                recordings.append(read_recording(path))
            except RecordingError as exc:
                raise ToolInputError(str(exc)) from exc
        if not recordings:
            raise ToolInputError(f"no recordings (*.json, *.json.gz) in {directory}")
        self._recordings = recordings

    def now(self) -> datetime:
        return max(r.window.end if r.window else r.recorded_at for r in self._recordings)

    def _describe(self, recording: Recording) -> str:
        name = f"{recording.namespace}/{recording.deployment or '*'}"
        if recording.window is None:
            return f"{name} (deploy mode)"
        return f"{name} {_iso(recording.window.start)}..{_iso(recording.window.end)}"

    def collect(
        self,
        namespace: str,
        deployment: Optional[str],
        window: Optional[TimeWindow],
        baseline: Optional[TimeWindow],
    ) -> Recording:
        matching = [
            r for r in self._recordings
            if r.namespace == namespace and (deployment is None or r.deployment == deployment)
        ]
        if not matching:
            recorded = ", ".join(sorted({self._describe(r).split(" ")[0] for r in self._recordings}))
            raise ToolInputError(
                f"no recording of {namespace}/{deployment or '*'}; recorded: {recorded}"
            )
        if window is not None:
            matching = [
                r for r in matching
                if r.window is not None and _same(r.window.start, window.start) and _same(r.window.end, window.end)
            ]
            if not matching:
                raise ToolInputError(
                    f"no recording of {namespace}/{deployment or '*'} covers "
                    f"{_iso(window.start)}..{_iso(window.end)}; recorded windows: "
                    + ", ".join(self._describe(r) for r in self._recordings if r.namespace == namespace)
                )
        chosen = max(matching, key=lambda r: r.recorded_at)
        if baseline is not None and (
            chosen.window is None
            or not _same(chosen.window.baseline_start, baseline.start)
            or not _same(chosen.window.baseline_end, baseline.end)
        ):
            raise ToolInputError(
                f"the recording {self._describe(chosen)} was not made with the baseline "
                f"{_iso(baseline.start)}..{_iso(baseline.end)}"
            )
        return chosen

    def rollouts(self, namespace: str, since: datetime, until: datetime) -> list[Rollout]:
        found: dict[tuple[str, str], Rollout] = {}
        for recording in self._recordings:
            change = recording.deploy_change
            if recording.namespace != namespace or change is None:
                continue
            ts = change.deploy_time if change.deploy_time.tzinfo else change.deploy_time.replace(
                tzinfo=timezone.utc
            )
            if not since <= ts <= until:
                continue
            found[(change.deployment, change.to_revision)] = Rollout(
                deployment=change.deployment,
                revision=change.to_revision,
                ts=ts,
                images={_image_name(d.to_image): d.to_image for d in change.image_diffs},
                previous_images={
                    _image_name(d.to_image): d.from_image for d in change.image_diffs if d.from_image
                },
                replicas=change.replica_diff[1] if change.replica_diff else 0,
            )
        return sorted(found.values(), key=lambda r: (r.ts, r.deployment))


def _image_name(image: str) -> str:
    """``registry/team/api:1.2@sha256:…`` -> ``api`` (recordings do not keep container names)."""
    path = image.split("@", 1)[0].rsplit("/", 1)[-1]
    return path.split(":", 1)[0]

"""Recordings: everything the collectors returned for one analysis, so it can be replayed offline.

A recording holds the collector output (signals, redacted log text, the rollout diff, the
topology and the coverage of every source). Replaying it runs log clustering, regression
detection, the RCA rules and the narrative again without a cluster.
"""

from __future__ import annotations

import gzip
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from signalpilot.models import (
    AnalysisWindow,
    DeployChange,
    Signal,
    SourceCoverage,
    TopologyGraph,
)

RECORDING_SCHEMA = "perfsage.signalpilot.recording/1"
_SUFFIXES = (".json", ".json.gz")


class RecordingError(ValueError):
    """A recording cannot be written, read or understood."""


class Recording(BaseModel):
    """Collector output of one analysis."""

    model_config = ConfigDict(populate_by_name=True)

    schema_id: Literal["perfsage.signalpilot.recording/1"] = Field(
        default=RECORDING_SCHEMA, alias="schema"
    )
    signalpilot_version: str
    recorded_at: datetime
    namespace: str
    deployment: Optional[str] = None
    run_id: Optional[str] = None
    # Set for window analysis; None means the latest-rollout analysis.
    window: Optional[AnalysisWindow] = None
    # Signals the RCA rules see.
    rca_signals: list[Signal] = Field(default_factory=list)
    # Signals for regression detection; None means the same as rca_signals.
    timeline_signals: Optional[list[Signal]] = None
    # Redacted log text before (baseline or previous containers) and during (window or current).
    baseline_logs: str = ""
    window_logs: str = ""
    # Window lines from containers whose baseline is incomplete.
    incomplete_window_logs: str = ""
    baseline_reliable: bool = True
    deploy_change: Optional[DeployChange] = None
    topology: TopologyGraph = Field(default_factory=TopologyGraph)
    sources_used: list[str] = Field(default_factory=list)
    sources_succeeded: list[str] = Field(default_factory=list)
    collection_errors: list[str] = Field(default_factory=list)
    degraded: bool = False
    coverage: list[SourceCoverage] = Field(default_factory=list)

    def timeline(self) -> list[Signal]:
        """Signals for regression detection."""
        return self.rca_signals if self.timeline_signals is None else self.timeline_signals


def check_recording_path(path: Path) -> None:
    """Refuse a path that is not ``.json`` or ``.json.gz`` (checked before collecting)."""
    if not path.name.endswith(_SUFFIXES):
        raise RecordingError(f"Recording path {path} must end in .json or .json.gz")


def write_recording(recording: Recording, path: Path) -> None:
    """Write *recording* to *path* (gzip for ``.json.gz``), readable by the owner only."""
    check_recording_path(path)
    body = json.dumps(
        recording.model_dump(mode="json", by_alias=True, exclude_none=False),
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    if path.name.endswith(".gz"):
        body = gzip.compress(body, mtime=0)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
        os.chmod(path, 0o600)
    except OSError as exc:
        raise RecordingError(f"Recording cannot be written to {path}: {exc}") from exc


def read_recording(path: Path) -> Recording:
    """Read a recording written by :func:`write_recording`."""
    check_recording_path(path)
    try:
        raw = path.read_bytes()
        if path.name.endswith(".gz"):
            raw = gzip.decompress(raw)
        payload = json.loads(raw)
    except (OSError, EOFError, ValueError) as exc:
        raise RecordingError(f"Recording {path} cannot be read: {exc}") from exc
    if not isinstance(payload, dict):
        raise RecordingError(f"Recording {path} is not a JSON object")
    schema = payload.get("schema")
    if schema != RECORDING_SCHEMA:
        raise RecordingError(
            f"Recording {path} has schema {schema!r}; this version reads {RECORDING_SCHEMA}"
        )
    try:
        return Recording.model_validate(payload)
    except ValidationError as exc:
        raise RecordingError(f"Recording {path} is not valid: {str(exc)[:500]}") from exc

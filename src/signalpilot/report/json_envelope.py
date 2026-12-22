"""Versioned JSON envelope: the stable output contract for integrations."""

from __future__ import annotations

import json
import math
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


def dumps_envelope(envelope: dict[str, Any]) -> str:
    """Serialise *envelope* as strict JSON; NaN and Infinity are errors, not output."""
    try:
        return json.dumps(envelope, allow_nan=False)
    except ValueError as exc:
        paths = ", ".join(_non_finite_paths(envelope, "$")) or "unknown path"
        raise ValueError(
            f"Cannot write the JSON envelope: non-finite number at {paths} ({exc})"
        ) from exc


def _non_finite_paths(value: Any, path: str) -> list[str]:
    """JSON paths of every NaN or infinite float under *value*."""
    if isinstance(value, float):
        return [] if math.isfinite(value) else [path]
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _non_finite_paths(v, f"{path}.{k}")]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in _non_finite_paths(v, f"{path}[{i}]")]
    return []

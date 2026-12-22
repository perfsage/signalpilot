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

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

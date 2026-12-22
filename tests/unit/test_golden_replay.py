"""Golden fixtures: recordings of every sample scenario replay to what the live analysis found.

Re-record with ``scripts/record_golden_fixtures.py`` against a cluster running deploy/samples.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.recording import read_recording
from signalpilot.config import get_settings

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "fixtures" / "recordings"
EXPECTED: dict[str, Any] = json.loads((REPO / "tests" / "fixtures" / "recordings.expected.json").read_text())
CONFIDENCE_TOLERANCE = 0.05


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Replay must not depend on the machine's saved settings (git repo, Prometheus, LLM).
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _key(finding: dict[str, Any]) -> tuple[str, str, str, str]:
    return (finding["rule_id"], finding["target_kind"], finding["target_name"], finding["severity"])


def _replayed(name: str) -> list[dict[str, Any]]:
    analysis = AnalysisPipeline().replay(read_recording(FIXTURES / name))
    return [
        {
            "rule_id": f.rule_id,
            "target_kind": f.target.kind,
            "target_name": f.target.name,
            "severity": f.severity.value,
            "confidence": f.confidence,
        }
        for f in analysis.findings
    ]


def _assert_parity(name: str, replayed: list[dict[str, Any]]) -> None:
    expected = EXPECTED["findings"][name]
    assert sorted(map(_key, replayed)) == sorted(map(_key, expected)), name
    want = {_key(f): f["confidence"] for f in expected}
    for finding in replayed:
        assert abs(finding["confidence"] - want[_key(finding)]) <= CONFIDENCE_TOLERANCE, (name, finding)


def test_every_sample_scenario_has_a_recording() -> None:
    samples = sorted(p.name for p in (REPO / "deploy" / "samples").glob("*.yaml"))
    assert samples, "deploy/samples is empty"
    assert sorted(EXPECTED["scenarios"]) == samples
    for recording in set(EXPECTED["scenarios"].values()):
        assert (FIXTURES / recording).is_file(), recording
        assert recording in EXPECTED["findings"]


@pytest.mark.parametrize("name", sorted(EXPECTED["findings"]))
def test_replay_matches_the_live_analysis(name: str) -> None:
    _assert_parity(name, _replayed(name))


def _freeze_signalpilot_now(monkeypatch: pytest.MonkeyPatch, frozen: datetime) -> None:
    """Move SignalPilot's clock without replacing datetime itself.

    freeze_time swaps in FakeDatetime. Pydantic 2.14 then cannot rebuild
    Kubernetes models, and a failed freeze_time.__enter__ leaves time.monotonic
    frozen so later asyncio waits never finish. datetime.now cannot be patched
    on the immutable datetime type, so patch the datetime name in SignalPilot
    modules instead.
    """

    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz: timezone | None = None) -> datetime:
            return frozen.astimezone(tz) if tz is not None else frozen.replace(tzinfo=None)

    for name, module in list(sys.modules.items()):
        if module is None or not name.startswith("signalpilot"):
            continue
        if getattr(module, "datetime", None) is datetime:
            monkeypatch.setattr(module, "datetime", FrozenDateTime)


@pytest.mark.parametrize("name", sorted(EXPECTED["findings"]))
def test_replay_does_not_depend_on_the_current_time(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _replayed(name)  # Load lazy replay imports so their datetime bindings can be patched.
    _freeze_signalpilot_now(monkeypatch, datetime(2031, 6, 1, tzinfo=timezone.utc))
    _assert_parity(name, _replayed(name))

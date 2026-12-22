"""Shared options for CLI and web analysis entry points."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from signalpilot.analysis.window import TimeWindow

if TYPE_CHECKING:
    from signalpilot.analysis.loadtest import SampledEvidence


@dataclass
class AnalysisOptions:
    namespace: str
    deployment: Optional[str] = None
    git_repo: Optional[str] = None
    deep_network: bool = False
    persist: bool = True
    run_ai: bool = False
    window: Optional[TimeWindow] = None
    baseline: Optional[TimeWindow] = None
    run_id: Optional[str] = None
    # Write the collected evidence here (.json or .json.gz) for offline replay.
    record_to: Optional[Path] = None
    # Use this id instead of a new one (load-test mode announces it before the analysis runs).
    analysis_id: Optional[str] = None
    # Evidence sampled while a load test ran (window analysis only).
    samples: Optional[SampledEvidence] = None

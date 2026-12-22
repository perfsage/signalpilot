"""Shared options for CLI and web analysis entry points."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from signalpilot.analysis.window import TimeWindow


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

"""Apply optional LLM narrative polish to a persisted analysis (phase 2)."""

from __future__ import annotations

from signalpilot.config import get_settings
from signalpilot.models import Analysis
from signalpilot.narrate.deps import llm_deps_available, llm_install_hint
from signalpilot.narrate.llm import polish_narrative
from signalpilot.report.html import generate_html_report
from signalpilot.storage.analysis_store import AnalysisStore


def apply_ai_narrative(analysis_id: str) -> Analysis:
    """Load a saved analysis, run LLM polish, persist updated report."""
    store = AnalysisStore()
    analysis = store.load(analysis_id)
    if analysis is None:
        raise ValueError(f"Analysis '{analysis_id}' not found")

    settings = get_settings()
    if settings.llm_provider and settings.llm_api_key and not llm_deps_available(settings.llm_provider):
        raise RuntimeError(
            f"LLM optional dependencies not installed. Run: {llm_install_hint(settings.llm_provider)}"
        )

    base = analysis.narrative
    narrative = polish_narrative(analysis)
    ai_polished = narrative != base and llm_deps_available(settings.llm_provider or "")
    updated = analysis.model_copy(update={"narrative": narrative, "ai_polished": ai_polished})
    html = generate_html_report(updated)
    store.save(updated, html)
    return updated

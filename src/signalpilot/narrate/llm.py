"""
Optional LLM narrative polishing for PerfSage SignalPilot.

Requires SIGNALPILOT_LLM_PROVIDER env var ("openai" or "anthropic") and
SIGNALPILOT_LLM_API_KEY to be set. Falls back to template narrative if not.

Always grounds the LLM in deterministic context — never lets it hallucinate
K8s objects or recommendations not present in the Analysis.
"""
from __future__ import annotations

import logging

from signalpilot.config import get_settings
from signalpilot.models import Analysis
from signalpilot.narrate.deps import llm_deps_available, llm_install_hint
from signalpilot.narrate.template import generate_narrative
from signalpilot.storage.analysis_store import AnalysisStore

logger = logging.getLogger(__name__)


def polish_narrative(analysis: Analysis) -> str:
    """
    Polish the deterministic narrative with an LLM if configured.
    Falls back to template narrative if LLM is not configured or fails.
    """
    settings = get_settings()
    base_narrative = generate_narrative(analysis)

    if not settings.llm_provider or not settings.llm_api_key:
        return base_narrative

    if not llm_deps_available(settings.llm_provider):
        logger.info(
            "LLM provider '%s' configured but optional deps missing — %s",
            settings.llm_provider,
            llm_install_hint(settings.llm_provider),
        )
        return base_narrative

    try:
        return _call_llm(base_narrative, analysis, settings)
    except ImportError as exc:
        logger.info(
            "LLM import failed (%s) — %s",
            exc,
            llm_install_hint(settings.llm_provider or "openai"),
        )
        return base_narrative
    except Exception as exc:
        logger.warning("LLM narrative polish failed, using template: %s", exc)
        return base_narrative


def _prior_context(analysis: Analysis) -> str:
    """Summarize recent analyses for the same deployment (bounded)."""
    if not analysis.deployment:
        return ""
    store = AnalysisStore()
    prior = store.recent_for_deployment(
        analysis.namespace, analysis.deployment, limit=3
    )
    lines: list[str] = []
    for prev in prior:
        if prev.id == analysis.id:
            continue
        titles = ", ".join(f.title[:60] for f in prev.findings[:3]) or "no findings"
        lines.append(
            f"- {prev.ts.date()} id={prev.id}: {len(prev.findings)} finding(s) — {titles}"
        )
    if not lines:
        return ""
    return "PRIOR INCIDENTS (same deployment):\n" + "\n".join(lines) + "\n\n"


def _call_llm(base: str, analysis: Analysis, settings) -> str:
    """Call configured LLM to polish the narrative."""
    prior = _prior_context(analysis)
    prompt = (
        "You are a site reliability engineer writing a brief incident analysis report. "
        "Polish the following Kubernetes RCA summary into a clear, professional paragraph "
        "(max 5 sentences). Do NOT add findings, recommendations, or facts not in the text. "
        "Keep all specific values, names, and kubectl commands exactly as-is.\n\n"
        f"{prior}"
        f"DRAFT:\n{base}\n\nPOLISHED:"
    )
    timeout = settings.llm_timeout_s

    if settings.llm_provider == "openai":
        from openai import OpenAI

        client = OpenAI(api_key=settings.llm_api_key, timeout=timeout)
        response = client.chat.completions.create(
            model=settings.llm_model or "gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=settings.llm_max_tokens,
        )
        return response.choices[0].message.content.strip()

    if settings.llm_provider == "anthropic":
        from anthropic import Anthropic

        client = Anthropic(api_key=settings.llm_api_key, timeout=timeout)
        response = client.messages.create(
            model=settings.llm_model or "claude-3-haiku-20240307",
            max_tokens=settings.llm_max_tokens,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text.strip()

    return base

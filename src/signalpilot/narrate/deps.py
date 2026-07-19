"""Optional LLM provider dependency checks."""

from __future__ import annotations

import importlib.util


def llm_deps_available(provider: str) -> bool:
    """Return True if the optional package for *provider* is installed."""
    pkg = {"openai": "openai", "anthropic": "anthropic"}.get(provider)
    if not pkg:
        return False
    return importlib.util.find_spec(pkg) is not None


def llm_install_hint(provider: str) -> str:
    """Human-readable install command for missing LLM deps."""
    return "pip install 'signalpilot[llm]'  # or: pip install openai anthropic"

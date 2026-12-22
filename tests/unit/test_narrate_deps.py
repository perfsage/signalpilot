from datetime import datetime, timezone
from unittest.mock import patch

from signalpilot.models import Analysis
from signalpilot.narrate.deps import llm_deps_available, llm_install_hint
from signalpilot.narrate.llm import polish_narrative


def test_llm_install_hint():
    assert "signalpilot[llm]" in llm_install_hint("openai")


def test_polish_skips_when_deps_missing():
    analysis = Analysis(
        id="x1",
        ts=datetime.now(timezone.utc),
        namespace="ns",
        deploy_change=None,
        narrative="",
    )
    with patch("signalpilot.narrate.llm.get_settings") as gs:
        gs.return_value.llm_provider = "openai"
        gs.return_value.llm_api_key = "sk-test"
        with patch("signalpilot.narrate.llm.llm_deps_available", return_value=False):
            with patch("signalpilot.narrate.llm.generate_narrative", return_value="template text"):
                result = polish_narrative(analysis)
    assert result == "template text"


def test_llm_deps_available_unknown_provider():
    assert llm_deps_available("unknown") is False

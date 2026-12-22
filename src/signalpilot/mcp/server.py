"""``signalpilot mcp``: the read-only MCP server over stdio (official MCP Python SDK)."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Annotated, Optional

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from signalpilot import __version__
from signalpilot.analysis.recording import RecordingError
from signalpilot.mcp.sanitize import UNTRUSTED_NOTICE, OutputTooLargeError, clean_text
from signalpilot.mcp.sources import ToolInputError
from signalpilot.mcp.tools import MAX_EVIDENCE, MAX_TIMELINE_EVENTS, Investigator, render

logger = logging.getLogger(__name__)

INSTRUCTIONS = f"""PerfSage SignalPilot explains what happened in a Kubernetes namespace during any time
window (a load test, an incident, a release). Every tool is read-only.

Start with `issues` (or `investigate` with a window), then follow an issue with
`investigate(analysis_id, issue_id)` and `get_evidence`. `get_changes` lists rollouts,
`timeline` orders what happened, `compare_windows` explains what changed between two windows.
Windows are START..END in RFC 3339, epoch seconds, `now` or `now-<N><s|m|h|d>`, at most 24 h.
Check `coverage` and `degraded` before concluding that nothing is wrong.

{UNTRUSTED_NOTICE}"""

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)

Namespace = Annotated[str, Field(description="Kubernetes namespace")]
Deployment = Annotated[Optional[str], Field(description="Limit to one Deployment; omit for the whole namespace")]
Window = Annotated[
    Optional[str],
    Field(description="START..END, e.g. now-30m..now or 2026-12-22T14:00:00Z..2026-12-22T14:30:00Z; default the last hour"),
]
AnalysisId = Annotated[str, Field(description="analysis_id returned by issues or investigate")]
IssueId = Annotated[str, Field(description="issue_id returned by issues or investigate")]


def _run(tool: str, call: Callable[[], dict]) -> str:
    try:
        return render(tool, call())
    except (ToolInputError, RecordingError, OutputTooLargeError) as exc:
        raise ToolError(clean_text(str(exc))) from exc
    except (ValueError, RuntimeError) as exc:
        # The pipeline's own errors: no kubeconfig, unknown namespace, unusable window.
        logger.warning("SignalPilot MCP tool %s: %s", tool, exc)
        raise ToolError(clean_text(f"{tool}: {exc}")) from exc
    except Exception as exc:
        logger.exception("SignalPilot MCP tool %s failed", tool)
        raise ToolError(clean_text(f"{tool} failed: {type(exc).__name__}: {exc}")) from exc


def build_server(investigator: Investigator) -> MCPServer:
    """An MCP server whose tools answer from *investigator*."""
    server = MCPServer(
        name="signalpilot",
        title="PerfSage SignalPilot",
        instructions=INSTRUCTIONS,
        version=__version__,
        website_url="https://perfsage.com/signalpilot/",
        log_level="WARNING",
    )

    @server.tool(annotations=READ_ONLY, structured_output=False)
    def issues(namespace: Namespace, deployment: Deployment = None, window: Window = None) -> str:
        """Ranked issues (root causes with severity and confidence) in a namespace for a time window."""
        return _run("issues", lambda: investigator.issues(namespace, deployment, window))

    @server.tool(annotations=READ_ONLY, structured_output=False)
    def investigate(
        namespace: Annotated[Optional[str], Field(description="Investigate a window in this namespace")] = None,
        deployment: Deployment = None,
        window: Window = None,
        baseline_window: Annotated[
            Optional[str], Field(description="Reference window to compare with; default the same length just before")
        ] = None,
        analysis_id: Annotated[Optional[str], Field(description="Investigate one issue of this analysis")] = None,
        issue_id: Annotated[Optional[str], Field(description="The issue to investigate (with analysis_id)")] = None,
    ) -> str:
        """Explain a window (namespace [+ window]) or one issue (analysis_id + issue_id): narrative,
        issues with explanations and fixes, regressions, new log patterns and the rollout."""
        return _run("investigate", lambda: investigator.investigate(
            namespace, deployment, window, baseline_window, analysis_id, issue_id
        ))

    @server.tool(annotations=READ_ONLY, structured_output=False)
    def get_evidence(
        analysis_id: AnalysisId,
        issue_id: IssueId,
        limit: Annotated[int, Field(ge=1, le=MAX_EVIDENCE, description="Most items to return")] = 100,
    ) -> str:
        """Every evidence item (signals, log patterns, commits) behind one issue."""
        return _run("get_evidence", lambda: investigator.get_evidence(analysis_id, issue_id, limit))

    @server.tool(annotations=READ_ONLY, structured_output=False)
    def get_changes(
        namespace: Namespace,
        since: Annotated[Optional[str], Field(description="Start time; default 24 hours before until")] = None,
        until: Annotated[Optional[str], Field(description="End time; default now")] = None,
    ) -> str:
        """Deployment rollouts in a namespace: revision, time, images before and after."""
        return _run("get_changes", lambda: investigator.get_changes(namespace, since, until))

    @server.tool(annotations=READ_ONLY, structured_output=False)
    def timeline(
        namespace: Namespace,
        deployment: Deployment = None,
        window: Window = None,
        limit: Annotated[
            int, Field(ge=1, le=MAX_TIMELINE_EVENTS, description="Most events; the most severe are kept")
        ] = 200,
    ) -> str:
        """What happened, in order (rollouts, restarts, OOM kills, events, log error bursts), plus the
        peak of every metric series in the window."""
        return _run("timeline", lambda: investigator.timeline(namespace, deployment, window, limit))

    @server.tool(annotations=READ_ONLY, structured_output=False)
    def compare_windows(
        namespace: Namespace,
        window_a: Annotated[str, Field(description="The earlier, reference window START..END")],
        window_b: Annotated[str, Field(description="The window to explain START..END; starts after window_a ends")],
        deployment: Deployment = None,
    ) -> str:
        """What changed from window A to window B: metric regressions, issues new in B, resolved in B
        and present in both."""
        return _run("compare_windows", lambda: investigator.compare_windows(
            namespace, window_a, window_b, deployment
        ))

    return server

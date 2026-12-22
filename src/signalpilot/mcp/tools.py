"""The read-only questions an agent can ask SignalPilot, independent of the MCP transport."""

from __future__ import annotations

import re
import sqlite3
import threading
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from pydantic import ValidationError

from signalpilot.analysis.recording import Recording
from signalpilot.analysis.window import (
    TimeWindow,
    WindowError,
    parse_time,
    parse_window,
    peak_per_series,
    validate_baseline,
)
from signalpilot.collectors.deploy import Rollout
from signalpilot.mcp.sanitize import MAX_OUTPUT_CHARS, UNTRUSTED_NOTICE, bounded_json, clean
from signalpilot.mcp.sources import Source, ToolInputError
from signalpilot.models import (
    Analysis,
    DeployChange,
    Finding,
    GitChange,
    LogCluster,
    Severity,
    Signal,
    SignalKind,
    Target,
)

__all__ = ["Investigator", "ToolInputError", "render", "MCP_SCHEMA"]

MCP_SCHEMA = "perfsage.signalpilot.mcp/1"
CACHE_SIZE = 20
DEFAULT_CHANGES_LOOKBACK = timedelta(hours=24)
MAX_TIMELINE_EVENTS = 500
MAX_EVIDENCE = 200
MAX_METRIC_PEAKS = 30
_EVIDENCE_IN_DETAIL = 10

_NAMESPACE_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# Kinds that are things happening, rather than samples of a level or a rate.
HAPPENINGS = frozenset({
    SignalKind.RESTART, SignalKind.OOM_KILLED, SignalKind.CRASH_LOOP, SignalKind.IMAGE_PULL_ERROR,
    SignalKind.PROBE_FAILURE, SignalKind.PENDING_POD, SignalKind.CONTAINER_UNAVAILABLE,
    SignalKind.EVENT, SignalKind.NODE_CONDITION, SignalKind.LOG_ERROR_RATE, SignalKind.LOG_CLUSTER,
})
_SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}


def render(tool: str, payload: dict[str, Any], max_chars: int = MAX_OUTPUT_CHARS) -> str:
    """The JSON text a tool returns: versioned, with the untrusted-data notice, cleaned and bounded."""
    envelope = {"schema": MCP_SCHEMA, "tool": tool, "untrusted_data_notice": UNTRUSTED_NOTICE, **payload}
    return bounded_json(clean(envelope), max_chars)


def _iso(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _target(target: Target) -> str:
    return "/".join([target.kind, target.name, *([target.container] if target.container else [])])


def _check_namespace(namespace: str) -> str:
    if not isinstance(namespace, str) or not _NAMESPACE_RE.fullmatch(namespace):
        raise ToolInputError(f"namespace {namespace!r} is not a Kubernetes namespace name")
    return namespace


def _check_deployment(deployment: Optional[str]) -> Optional[str]:
    if deployment is not None and not _NAME_RE.fullmatch(deployment):
        raise ToolInputError(f"deployment {deployment!r} is not a Kubernetes object name")
    return deployment


def _check_id(name: str, value: str) -> str:
    if not _ID_RE.fullmatch(value):
        raise ToolInputError(f"{name} {value!r} must be 1-64 letters, digits, '-' or '_'")
    return value


def _check_limit(limit: int, maximum: int) -> int:
    if not 1 <= limit <= maximum:
        raise ToolInputError(f"limit must be between 1 and {maximum}, got {limit}")
    return limit


def _window(name: str, text: Optional[str], now: datetime) -> Optional[TimeWindow]:
    if text is None:
        return None
    try:
        return parse_window(text, now)
    except WindowError as exc:
        raise ToolInputError(f"{name} {text!r}: {exc}") from exc


def _window_json(analysis_window: Any) -> Optional[dict[str, Any]]:
    if analysis_window is None:
        return None
    return {
        "start": _iso(analysis_window.start),
        "end": _iso(analysis_window.end),
        "baseline_start": _iso(analysis_window.baseline_start),
        "baseline_end": _iso(analysis_window.baseline_end),
        "step_s": analysis_window.step_s,
    }


def _summary(finding: Finding) -> dict[str, Any]:
    return {
        "issue_id": finding.id,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": round(finding.confidence, 2),
        "blast_radius": round(finding.blast_radius, 2),
        "target": _target(finding.target),
    }


def _signal_json(signal: Signal) -> dict[str, Any]:
    return {
        "type": "signal",
        "ts": _iso(signal.ts),
        "source": signal.source.value,
        "kind": signal.kind.value,
        "severity": signal.severity.value,
        "target": _target(signal.target),
        "value": signal.value,
        "message": signal.message,
        "labels": dict(signal.labels),
    }


def _evidence_json(item: Any) -> dict[str, Any]:
    if isinstance(item, Signal):
        return _signal_json(item)
    if isinstance(item, LogCluster):
        return {
            "type": "log_cluster",
            "template": item.template,
            "count_before": item.count_before,
            "count_after": item.count_after,
            "is_new": item.is_new,
            "category": item.category,
            "sample_lines": list(item.sample_lines),
        }
    if isinstance(item, GitChange):
        return {
            "type": "git_change",
            "repo": item.repo,
            "from_sha": item.from_sha,
            "to_sha": item.to_sha,
            "suspect_commits": [
                {"sha": c.sha, "author": c.author, "message": c.message} for c in item.suspect_commits
            ],
            "suspect_files": list(item.suspect_files),
        }
    raise TypeError(f"unknown evidence type {type(item).__name__}")


def _detail(finding: Finding, evidence_limit: int = _EVIDENCE_IN_DETAIL) -> dict[str, Any]:
    return {
        **_summary(finding),
        "explanation": finding.explanation,
        "fixes": [
            {
                "kind": fix.kind,
                "description": fix.description,
                "kubectl_snippet": fix.kubectl_snippet,
                "yaml_snippet": fix.yaml_snippet,
                "expected_improvement": fix.expected_improvement,
            }
            for fix in finding.fixes
        ],
        "evidence_count": len(finding.evidence),
        "evidence": [_evidence_json(e) for e in finding.evidence[:evidence_limit]],
    }


def _deploy_json(change: Optional[DeployChange]) -> Optional[dict[str, Any]]:
    if change is None:
        return None
    return {
        "deployment": change.deployment,
        "from_revision": change.from_revision,
        "to_revision": change.to_revision,
        "deploy_time": _iso(change.deploy_time),
        "images": [{"from": d.from_image, "to": d.to_image} for d in change.image_diffs],
        "env_changed": {k: {"from": v[0], "to": v[1]} for k, v in change.env_diff.items()},
        "resources": [d.model_dump(mode="json") for d in change.resource_diffs],
        "config_refs_changed": list(change.config_ref_changes),
        "replicas": list(change.replica_diff) if change.replica_diff else None,
    }


def _rollout_json(rollout: Rollout) -> dict[str, Any]:
    return {
        "kind": "rollout",
        "deployment": rollout.deployment,
        "revision": rollout.revision,
        "ts": _iso(rollout.ts),
        "images": dict(rollout.images),
        "previous_images": dict(rollout.previous_images),
        "replicas": rollout.replicas,
        "current": rollout.current,
        "reused_template": rollout.reused,
        "change_cause": rollout.change_cause,
    }


def _coverage(analysis: Analysis) -> list[dict[str, str]]:
    return [{"source": c.source, "status": c.status, "detail": c.detail} for c in analysis.source_coverage]


def _regressions(analysis: Analysis, limit: int = 30) -> list[dict[str, Any]]:
    ranked = sorted(analysis.regressions, key=lambda r: (not r.is_regression, -abs(r.pct_change)))
    return [
        {
            "metric": r.metric,
            "before_mean": r.before_mean,
            "after_mean": r.after_mean,
            "pct_change": round(r.pct_change, 2),
            "z_score": round(r.z_score, 2),
            "is_regression": r.is_regression,
        }
        for r in ranked[:limit]
    ]


def _issue_key(finding: Finding) -> tuple[str, str, str, str]:
    from signalpilot.rca.rules import DEPLOYMENT_POD_NAME

    name = finding.target.name
    if finding.target.kind == "Pod":
        match = DEPLOYMENT_POD_NAME.fullmatch(name)
        name = match.group(1) if match else name
    return (finding.rule_id or finding.title, finding.target.kind, name, finding.target.container or "")


class Investigator:
    """Answers the MCP tools; keeps the last analyses so issues can be followed up."""

    def __init__(self, source: Source, *, cache_size: int = CACHE_SIZE) -> None:
        self.source = source
        self._cache: OrderedDict[str, Analysis] = OrderedDict()
        self._cache_size = cache_size
        self._lock = threading.Lock()

    # ── analyses ────────────────────────────────────────────────────────────

    def _analyse(
        self,
        namespace: str,
        deployment: Optional[str],
        window: Optional[TimeWindow],
        baseline: Optional[TimeWindow] = None,
    ) -> Analysis:
        from signalpilot.analysis.pipeline import AnalysisPipeline

        recording = self.source.collect(namespace, deployment, window, baseline)
        analysis = AnalysisPipeline().replay(recording)
        with self._lock:
            self._cache[analysis.id] = analysis
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return analysis

    def _analysis(self, analysis_id: str) -> Analysis:
        _check_id("analysis_id", analysis_id)
        with self._lock:
            cached = self._cache.get(analysis_id)
        if cached is not None:
            return cached
        saved = _load_saved(analysis_id)
        if saved is None:
            raise ToolInputError(
                f"analysis {analysis_id!r} is not in this session or the saved history; "
                "run issues or investigate first"
            )
        return saved

    def _finding(self, analysis: Analysis, issue_id: str) -> Finding:
        _check_id("issue_id", issue_id)
        for finding in analysis.findings:
            if finding.id == issue_id:
                return finding
        known = ", ".join(f.id for f in analysis.findings) or "none"
        raise ToolInputError(f"analysis {analysis.id!r} has no issue {issue_id!r}; its issues are: {known}")

    def _header(self, analysis: Analysis) -> dict[str, Any]:
        return {
            "analysis_id": analysis.id,
            "source": self.source.label,
            "namespace": analysis.namespace,
            "deployment": analysis.deployment,
            "run_id": analysis.run_id,
            "window": _window_json(analysis.window),
            "degraded": analysis.degraded,
            "coverage": _coverage(analysis),
        }

    # ── tools ───────────────────────────────────────────────────────────────

    def issues(
        self, namespace: str, deployment: Optional[str] = None, window: Optional[str] = None
    ) -> dict[str, Any]:
        """Ranked issues in a namespace (or one deployment) for a window; default the last hour."""
        _check_namespace(namespace)
        _check_deployment(deployment)
        analysis = self._analyse(namespace, deployment, _window("window", window, self.source.now()))
        return {
            **self._header(analysis),
            "issues": [_summary(f) for f in analysis.findings],
            "next": "investigate(analysis_id, issue_id) explains an issue; get_evidence lists its evidence.",
        }

    def investigate(
        self,
        namespace: Optional[str] = None,
        deployment: Optional[str] = None,
        window: Optional[str] = None,
        baseline_window: Optional[str] = None,
        analysis_id: Optional[str] = None,
        issue_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Explain a window (namespace + window) or one issue (analysis_id + issue_id)."""
        by_issue = analysis_id is not None or issue_id is not None
        by_window = namespace is not None
        if by_issue == by_window:
            raise ToolInputError(
                "investigate needs either namespace (with optional deployment, window and "
                "baseline_window) or analysis_id with issue_id, not both"
            )
        if by_issue:
            if analysis_id is None or issue_id is None:
                raise ToolInputError("analysis_id and issue_id go together (both come from the issues tool)")
            if deployment is not None or window is not None or baseline_window is not None:
                raise ToolInputError("deployment, window and baseline_window apply to a window investigation only")
            return self._investigate_issue(analysis_id, issue_id)

        assert namespace is not None
        _check_namespace(namespace)
        _check_deployment(deployment)
        now = self.source.now()
        parsed_window = _window("window", window, now)
        baseline = _window("baseline_window", baseline_window, now)
        if baseline is not None:
            if parsed_window is None:
                raise ToolInputError("baseline_window needs an explicit window")
            try:
                validate_baseline(baseline, parsed_window)
            except WindowError as exc:
                raise ToolInputError(str(exc)) from exc
        analysis = self._analyse(namespace, deployment, parsed_window, baseline)
        new_clusters = sorted(analysis.log_clusters, key=lambda c: (not c.is_new, -c.count_after))
        return {
            **self._header(analysis),
            "collection_errors": analysis.collection_errors[:20],
            "narrative": analysis.narrative,
            "issues": [_detail(f, evidence_limit=3) for f in analysis.findings],
            "regressions": _regressions(analysis),
            "log_clusters": [_evidence_json(c) for c in new_clusters[:10]],
            "deploy_change": _deploy_json(analysis.deploy_change),
            "next": "get_evidence(analysis_id, issue_id) lists all evidence of an issue.",
        }

    def _investigate_issue(self, analysis_id: str, issue_id: str) -> dict[str, Any]:
        analysis = self._analysis(analysis_id)
        finding = self._finding(analysis, issue_id)
        same_target = [
            _summary(f) for f in analysis.findings
            if f.id != finding.id and f.target.name == finding.target.name
        ]
        new_clusters = [c for c in analysis.log_clusters if c.is_new][:5]
        return {
            **self._header(analysis),
            "issue": _detail(finding),
            "related": {
                "same_target_issues": same_target,
                "regressions": [r for r in _regressions(analysis) if r["is_regression"]],
                "new_log_clusters": [_evidence_json(c) for c in new_clusters],
                "deploy_change": _deploy_json(analysis.deploy_change),
            },
            "next": f"get_evidence(analysis_id={analysis.id!r}, issue_id={finding.id!r}) lists all "
                    f"{len(finding.evidence)} evidence item(s).",
        }

    def get_evidence(self, analysis_id: str, issue_id: str, limit: int = 100) -> dict[str, Any]:
        """Every evidence item behind one issue."""
        _check_limit(limit, MAX_EVIDENCE)
        analysis = self._analysis(analysis_id)
        finding = self._finding(analysis, issue_id)
        return {
            "analysis_id": analysis.id,
            "issue_id": finding.id,
            "rule_id": finding.rule_id,
            "target": _target(finding.target),
            "total": len(finding.evidence),
            "evidence": [_evidence_json(e) for e in finding.evidence[:limit]],
        }

    def timeline(
        self,
        namespace: str,
        deployment: Optional[str] = None,
        window: Optional[str] = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        """What happened, in order: rollouts, restarts, OOM kills, events, log error bursts."""
        _check_namespace(namespace)
        _check_deployment(deployment)
        _check_limit(limit, MAX_TIMELINE_EVENTS)
        recording = self.source.collect(
            namespace, deployment, _window("window", window, self.source.now()), None
        )
        events, metric_peaks = _timeline(recording)
        dropped = max(0, len(events) - limit)
        if dropped:
            kept = sorted(events, key=lambda e: (_SEVERITY_RANK[Severity(e["severity"])], e["ts"]))[:limit]
            events = sorted(kept, key=lambda e: e["ts"])
        return {
            "source": self.source.label,
            "namespace": recording.namespace,
            "deployment": recording.deployment,
            "window": _window_json(recording.window),
            "coverage": [{"source": c.source, "status": c.status, "detail": c.detail} for c in recording.coverage],
            "events": events,
            "events_dropped": dropped,
            "metric_peaks": metric_peaks,
        }

    def get_changes(
        self, namespace: str, since: Optional[str] = None, until: Optional[str] = None
    ) -> dict[str, Any]:
        """Deployment rollouts in a namespace; default the last 24 hours."""
        _check_namespace(namespace)
        now = self.source.now()
        try:
            end = parse_time(until, now) if until is not None else now
            start = parse_time(since, now) if since is not None else end - DEFAULT_CHANGES_LOOKBACK
        except WindowError as exc:
            raise ToolInputError(str(exc)) from exc
        if start >= end:
            raise ToolInputError(f"since {_iso(start)} is not before until {_iso(end)}")
        return {
            "source": self.source.label,
            "namespace": namespace,
            "since": _iso(start),
            "until": _iso(end),
            "changes": [_rollout_json(r) for r in self.source.rollouts(namespace, start, end)],
        }

    def compare_windows(
        self, namespace: str, window_a: str, window_b: str, deployment: Optional[str] = None
    ) -> dict[str, Any]:
        """What changed from window A (earlier, the reference) to window B."""
        _check_namespace(namespace)
        _check_deployment(deployment)
        now = self.source.now()
        a = _window("window_a", window_a, now)
        b = _window("window_b", window_b, now)
        assert a is not None and b is not None
        if a.end > b.start:
            raise ToolInputError(
                f"window_a must end before window_b starts (A ends {_iso(a.end)}, B starts {_iso(b.start)})"
            )
        analysis_b = self._analyse(namespace, deployment, b, a)
        analysis_a = self._analyse(namespace, deployment, a)
        a_keys = {_issue_key(f): f for f in analysis_a.findings}
        b_keys = {_issue_key(f): f for f in analysis_b.findings}
        return {
            "source": self.source.label,
            "namespace": namespace,
            "deployment": deployment,
            "window_a": {"analysis_id": analysis_a.id, **(_window_json(analysis_a.window) or {})},
            "window_b": {"analysis_id": analysis_b.id, **(_window_json(analysis_b.window) or {})},
            "degraded": analysis_a.degraded or analysis_b.degraded,
            "coverage_a": _coverage(analysis_a),
            "coverage_b": _coverage(analysis_b),
            "regressions": _regressions(analysis_b),
            "new_in_b": [_summary(f) for k, f in b_keys.items() if k not in a_keys],
            "resolved_in_b": [_summary(f) for k, f in a_keys.items() if k not in b_keys],
            "in_both": [
                {**_summary(f), "severity_a": a_keys[k].severity.value}
                for k, f in b_keys.items() if k in a_keys
            ],
            "note": "Issues are matched by rule and workload; pod names are reduced to their deployment.",
        }


def _timeline(recording: Recording) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    window = (
        TimeWindow(recording.window.start, recording.window.end) if recording.window is not None else None
    )

    def inside(ts: datetime) -> bool:
        return window is None or window.contains(ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc))

    events: list[dict[str, Any]] = []
    change = recording.deploy_change
    if change is not None and inside(change.deploy_time):
        images = ", ".join(f"{d.from_image} -> {d.to_image}" for d in change.image_diffs)
        events.append({
            "ts": _iso(change.deploy_time),
            "kind": "rollout",
            "severity": Severity.INFO.value,
            "target": f"Deployment/{change.deployment}",
            "message": f"{change.deployment} rolled out revision {change.from_revision} -> "
                       f"{change.to_revision}" + (f" ({images})" if images else ""),
        })
    seen: set[tuple[str, str, str, str]] = set()
    for signal in recording.rca_signals:
        if signal.kind not in HAPPENINGS or not inside(signal.ts):
            continue
        key = (_iso(signal.ts), signal.kind.value, _target(signal.target), signal.message)
        if key in seen:
            continue
        seen.add(key)
        events.append({
            "ts": key[0], "kind": signal.kind.value, "severity": signal.severity.value,
            "target": key[2], "value": signal.value, "message": signal.message,
        })
    events.sort(key=lambda e: e["ts"])

    levels = [s for s in recording.timeline() if s.kind not in HAPPENINGS]
    peaks = peak_per_series(levels, window) if window is not None else [s for s in levels if s.value is not None]
    peaks.sort(key=lambda s: (_SEVERITY_RANK[s.severity], -(s.value or 0.0)))
    metric_peaks = [
        {"kind": s.kind.value, "target": _target(s.target), "peak": s.value, "ts": _iso(s.ts), "message": s.message}
        for s in peaks[:MAX_METRIC_PEAKS]
    ]
    return events, metric_peaks


def _load_saved(analysis_id: str) -> Optional[Analysis]:
    """An analysis from the local history, opened read-only; None when there is no history."""
    from signalpilot.config import Settings

    # Settings(), not get_settings(): merging the user config would create the database.
    path = Path(Settings().data_dir) / "signalpilot.db"
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT analysis_json FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ToolInputError(f"the analysis history {path} cannot be read: {exc}") from exc
    if row is None:
        return None
    try:
        return Analysis.model_validate_json(row[0])
    except ValidationError as exc:
        raise ToolInputError(f"saved analysis {analysis_id!r} cannot be read: {exc}") from exc

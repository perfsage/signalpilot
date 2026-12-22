"""The MCP tool layer: what an agent gets back for each question."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import pytest

from signalpilot.analysis.recording import Recording, write_recording
from signalpilot.analysis.window import TimeWindow
from signalpilot.collectors.deploy import Rollout
from signalpilot.config import get_settings
from signalpilot.mcp.sanitize import UNTRUSTED_NOTICE
from signalpilot.mcp.sources import ReplaySource
from signalpilot.mcp.tools import Investigator, ToolInputError, render
from signalpilot.models import (
    AnalysisWindow,
    DeployChange,
    ImageDiff,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


NOW = T(15)
LAST_HOUR = TimeWindow(T(14), T(15))


def signal(kind: SignalKind, ts: datetime, *, pod: str = "api-7d9f8b6c4d-x2x9z", value: Optional[float] = None,
           severity: Severity = Severity.HIGH, message: str = "", source: SignalSource = SignalSource.KUBE_API,
           ) -> Signal:
    return Signal(
        ts=ts, source=source, kind=kind, severity=severity,
        target=Target(kind="Pod", namespace="shop", name=pod, container="app"),
        value=value, message=message or kind.value,
    )


def oom(ts: datetime = T(14, 20), pod: str = "api-7d9f8b6c4d-x2x9z") -> Signal:
    return signal(SignalKind.OOM_KILLED, ts, pod=pod, severity=Severity.CRITICAL,
                  message="Container app last terminated due to OOMKilled")


def cpu(ts: datetime, value: float) -> Signal:
    return signal(SignalKind.CPU_THROTTLED, ts, value=value, source=SignalSource.PROMETHEUS,
                  severity=Severity.HIGH if value > 0.3 else Severity.INFO,
                  message=f"CPU throttle ratio: {value:.1%}")


def recording(window: TimeWindow, baseline: Optional[TimeWindow] = None, **update: object) -> Recording:
    baseline = baseline or TimeWindow(window.start - (window.end - window.start), window.start)
    base = Recording(
        signalpilot_version="1.2.0", recorded_at=window.end, namespace="shop", deployment="api",
        window=AnalysisWindow(start=window.start, end=window.end, baseline_start=baseline.start,
                              baseline_end=baseline.end, step_s=15),
        rca_signals=[oom()], timeline_signals=[], window_logs="", sources_used=["kube_api"],
        sources_succeeded=["kube_api"],
    )
    return base.model_copy(update=update)


class FakeSource:
    label = "fake"

    def __init__(self, recordings: dict[tuple[TimeWindow, Optional[TimeWindow]], Recording],
                 rollouts: Optional[list[Rollout]] = None) -> None:
        self.recordings = recordings
        self.calls: list[tuple[str, Optional[str], Optional[TimeWindow], Optional[TimeWindow]]] = []
        self._rollouts = rollouts or []

    def now(self) -> datetime:
        return NOW

    def collect(self, namespace: str, deployment: Optional[str], window: Optional[TimeWindow],
                baseline: Optional[TimeWindow]) -> Recording:
        self.calls.append((namespace, deployment, window, baseline))
        key = (window or LAST_HOUR, baseline)
        if key not in self.recordings:
            raise ToolInputError(f"no fake recording for {key}")
        return self.recordings[key]

    def rollouts(self, namespace: str, since: datetime, until: datetime) -> list[Rollout]:
        return [r for r in self._rollouts if since <= r.ts <= until]


@pytest.fixture(autouse=True)
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    yield tmp_path / "data"
    get_settings.cache_clear()


def investigator(**recordings: Recording) -> tuple[Investigator, FakeSource]:
    source = FakeSource({(LAST_HOUR, None): recordings.get("last_hour", recording(LAST_HOUR))})
    return Investigator(source), source


class TestIssues:
    def test_defaults_to_the_last_hour_and_lists_ranked_issues(self) -> None:
        inv, source = investigator()
        out = inv.issues("shop", deployment="api")
        assert source.calls == [("shop", "api", None, None)]
        assert out["window"]["start"] == "2026-12-22T14:00:00Z"
        assert out["analysis_id"]
        first = out["issues"][0]
        assert first["rule_id"] == "oom_killed" and first["severity"] == "critical"
        assert first["target"] == "Pod/api-7d9f8b6c4d-x2x9z/app"
        assert set(first) >= {"issue_id", "title", "confidence"}

    def test_explicit_window_is_parsed(self) -> None:
        window = TimeWindow(T(14, 30), T(14, 45))
        source = FakeSource({(window, None): recording(window)})
        Investigator(source).issues("shop", window="2026-12-22T14:30:00Z..2026-12-22T14:45:00Z")
        assert source.calls[0][2] == window

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            ({"namespace": "Bad_NS"}, "namespace"),
            ({"namespace": "shop", "deployment": "api;rm"}, "deployment"),
            ({"namespace": "shop", "window": "yesterday"}, "START..END"),
            ({"namespace": "shop", "window": "now..now-1h"}, "not before"),
        ],
    )
    def test_bad_input_is_a_tool_input_error(self, kwargs: dict[str, str], message: str) -> None:
        inv, _ = investigator()
        with pytest.raises(ToolInputError, match=message):
            inv.issues(**kwargs)


class TestInvestigate:
    def test_window_investigation_returns_narrative_issues_and_coverage(self) -> None:
        inv, _ = investigator()
        out = inv.investigate(namespace="shop", deployment="api")
        assert out["narrative"]
        assert out["issues"][0]["explanation"]
        assert out["issues"][0]["fixes"]
        assert out["coverage"] == [] and out["degraded"] is False

    def test_issue_investigation_reuses_the_analysis(self) -> None:
        inv, source = investigator()
        listed = inv.issues("shop", deployment="api")
        issue = listed["issues"][0]
        out = inv.investigate(analysis_id=listed["analysis_id"], issue_id=issue["issue_id"])
        assert len(source.calls) == 1
        assert out["issue"]["issue_id"] == issue["issue_id"]
        assert out["issue"]["evidence"][0]["kind"] == "oom_killed"
        assert "get_evidence" in out["next"]

    def test_issue_investigation_reads_saved_analyses_read_only(self, data_dir: Path) -> None:
        from signalpilot.analysis.pipeline import AnalysisPipeline
        from signalpilot.storage.analysis_store import AnalysisStore

        analysis = AnalysisPipeline().replay(recording(LAST_HOUR))
        AnalysisStore(data_dir).save(analysis, "<html/>")
        db = data_dir / "signalpilot.db"
        before = db.stat().st_mtime_ns
        inv = Investigator(FakeSource({}))
        out = inv.investigate(analysis_id=analysis.id, issue_id=analysis.findings[0].id)
        assert out["issue"]["rule_id"] == analysis.findings[0].rule_id
        assert db.stat().st_mtime_ns == before

    def test_unknown_analysis_and_issue_are_explained(self) -> None:
        inv, _ = investigator()
        with pytest.raises(ToolInputError, match="analysis 'nope'"):
            inv.get_evidence("nope", "x")
        listed = inv.issues("shop")
        with pytest.raises(ToolInputError, match="no issue 'x'"):
            inv.get_evidence(listed["analysis_id"], "x")

    def test_mixing_modes_is_refused(self) -> None:
        inv, _ = investigator()
        with pytest.raises(ToolInputError, match="either"):
            inv.investigate()
        with pytest.raises(ToolInputError, match="either"):
            inv.investigate(namespace="shop", analysis_id="abc", issue_id="x")
        with pytest.raises(ToolInputError, match="issue_id"):
            inv.investigate(analysis_id="abc")


class TestEvidence:
    def test_evidence_is_rendered_and_bounded(self) -> None:
        inv, _ = investigator()
        listed = inv.issues("shop")
        out = inv.get_evidence(listed["analysis_id"], listed["issues"][0]["issue_id"], limit=1)
        assert out["total"] >= 1 and len(out["evidence"]) == 1
        item = out["evidence"][0]
        assert item["type"] == "signal" and item["target"] == "Pod/api-7d9f8b6c4d-x2x9z/app"

    def test_limit_is_checked(self) -> None:
        inv, _ = investigator()
        with pytest.raises(ToolInputError, match="limit"):
            inv.get_evidence("abc", "x", limit=0)


class TestTimeline:
    def test_happenings_in_order_with_metric_peaks(self) -> None:
        rec = recording(
            LAST_HOUR,
            rca_signals=[oom(T(14, 20)), signal(SignalKind.RESTART, T(14, 5), value=3.0),
                         signal(SignalKind.EVENT, T(13, 10), message="before the window")],
            timeline_signals=[cpu(T(14, 10), 0.4), cpu(T(14, 15), 0.7)],
            deploy_change=DeployChange(deployment="api", namespace="shop", from_revision="1",
                                       to_revision="2", deploy_time=T(14, 1),
                                       image_diffs=[ImageDiff(from_image="a:1", to_image="a:2",
                                                              tag_changed=True, digest_changed=False)]),
        )
        inv, _ = investigator(last_hour=rec)
        out = inv.timeline("shop", deployment="api")
        assert [e["kind"] for e in out["events"]] == ["rollout", "restart", "oom_killed"]
        assert out["events"][0]["message"] == "api rolled out revision 1 -> 2 (a:1 -> a:2)"
        assert out["metric_peaks"] == [{
            "kind": "cpu_throttled", "target": "Pod/api-7d9f8b6c4d-x2x9z/app", "peak": 0.7,
            "ts": "2026-12-22T14:15:00Z", "message": "CPU throttle ratio: 70.0%",
        }]

    def test_limit_keeps_the_most_severe(self) -> None:
        rec = recording(LAST_HOUR, rca_signals=[
            signal(SignalKind.EVENT, T(14, m), severity=Severity.LOW, message=f"e{m}") for m in range(10)
        ] + [oom(T(14, 30))])
        inv, _ = investigator(last_hour=rec)
        out = inv.timeline("shop", limit=3)
        assert len(out["events"]) == 3 and out["events_dropped"] == 8
        assert "oom_killed" in [e["kind"] for e in out["events"]]


class TestChanges:
    def test_rollouts_in_the_last_day_by_default(self) -> None:
        rollouts = [
            Rollout(deployment="api", revision="2", ts=T(10), images={"app": "a:2"},
                    previous_images={"app": "a:1"}, replicas=3, current=True),
            Rollout(deployment="api", revision="1", ts=NOW - timedelta(days=2), images={"app": "a:1"}),
        ]
        inv = Investigator(FakeSource({}, rollouts))
        out = inv.get_changes("shop")
        assert [c["revision"] for c in out["changes"]] == ["2"]
        assert out["changes"][0]["kind"] == "rollout"
        assert out["since"] == "2026-12-21T15:00:00Z" and out["until"] == "2026-12-22T15:00:00Z"

    def test_range_order_is_checked(self) -> None:
        inv = Investigator(FakeSource({}))
        with pytest.raises(ToolInputError, match="before"):
            inv.get_changes("shop", since="now", until="now-1h")


class TestCompareWindows:
    def test_b_is_compared_against_a(self) -> None:
        a = TimeWindow(T(13), T(13, 30))
        b = TimeWindow(T(14), T(14, 30))
        quiet = [cpu(T(13, m), 0.05) for m in (5, 10, 15, 20)]
        busy = [cpu(T(14, m), 0.6) for m in (5, 10, 15, 20)]
        rec_a = recording(a, rca_signals=[], timeline_signals=quiet)
        rec_b = recording(b, baseline=a, rca_signals=[oom(T(14, 20)), busy[1]], timeline_signals=quiet + busy)
        inv = Investigator(FakeSource({(a, None): rec_a, (b, a): rec_b}))
        out = inv.compare_windows(
            "shop", "2026-12-22T13:00:00Z..2026-12-22T13:30:00Z", "2026-12-22T14:00:00Z..2026-12-22T14:30:00Z",
            deployment="api",
        )
        assert {i["rule_id"] for i in out["new_in_b"]} >= {"oom_killed", "cpu_throttled"}
        assert out["resolved_in_b"] == [] and out["in_both"] == []
        assert any(r["metric"] == "cpu_throttled" and r["is_regression"] for r in out["regressions"])

    def test_windows_must_be_ordered(self) -> None:
        inv = Investigator(FakeSource({}))
        with pytest.raises(ToolInputError, match="window_a must end before window_b"):
            inv.compare_windows("shop", "now-30m..now", "now-2h..now-1h")


class TestRender:
    def test_render_wraps_cleans_and_bounds(self) -> None:
        text = render("issues", {"issues": [{"title": "\x1b[31mpassword=hunter22\x1b[0m"}] * 2000})
        out = json.loads(text)
        assert out["schema"] == "perfsage.signalpilot.mcp/1"
        assert out["tool"] == "issues"
        assert out["untrusted_data_notice"] == UNTRUSTED_NOTICE
        assert out["issues"][0]["title"] == "password=[REDACTED]"
        assert len(text) <= 60_000 and out["truncated"]


class TestReplaySource:
    def test_replays_recordings_from_a_directory(self, tmp_path: Path) -> None:
        write_recording(recording(LAST_HOUR), tmp_path / "api.json.gz")
        source = ReplaySource(tmp_path)
        assert source.now() == LAST_HOUR.end
        out = Investigator(source).issues("shop", deployment="api")
        assert out["issues"][0]["rule_id"] == "oom_killed"
        assert out["source"] == "replay"

    def test_unknown_namespace_lists_what_is_recorded(self, tmp_path: Path) -> None:
        write_recording(recording(LAST_HOUR), tmp_path / "api.json")
        with pytest.raises(ToolInputError, match=r"recorded: shop/api"):
            Investigator(ReplaySource(tmp_path)).issues("other")

    def test_window_must_match_a_recording(self, tmp_path: Path) -> None:
        write_recording(recording(LAST_HOUR), tmp_path / "api.json")
        with pytest.raises(ToolInputError, match=r"no recording of shop/\* covers"):
            Investigator(ReplaySource(tmp_path)).issues("shop", window="2026-12-22T10:00:00Z..2026-12-22T11:00:00Z")

    def test_empty_directory_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ToolInputError, match="no recordings"):
            ReplaySource(tmp_path)

    def test_rollouts_come_from_recorded_deploy_changes(self, tmp_path: Path) -> None:
        change = DeployChange(deployment="api", namespace="shop", from_revision="1", to_revision="2",
                              deploy_time=T(14, 1), image_diffs=[ImageDiff(
                                  from_image="a:1", to_image="a:2", tag_changed=True, digest_changed=False)])
        write_recording(recording(LAST_HOUR, deploy_change=change), tmp_path / "api.json")
        out = Investigator(ReplaySource(tmp_path)).get_changes("shop", since="now-1h", until="now")
        assert out["changes"][0]["revision"] == "2"


def test_saved_analysis_lookup_does_not_create_a_database(data_dir: Path) -> None:
    inv, _ = investigator()
    with pytest.raises(ToolInputError):
        inv.get_evidence("abc123", "x")
    assert not (data_dir / "signalpilot.db").exists()


def test_corrupt_saved_analysis_is_reported(data_dir: Path) -> None:
    from signalpilot.storage.database import init_db

    init_db(data_dir)
    with sqlite3.connect(data_dir / "signalpilot.db") as conn:
        conn.execute(
            "INSERT INTO analyses (id, ts, namespace, analysis_json, report_html) "
            "VALUES ('abc123', '2026-12-22', 'shop', '{broken', '')"
        )
    inv, _ = investigator()
    with pytest.raises(ToolInputError, match="abc123.*cannot be read"):
        inv.get_evidence("abc123", "x")

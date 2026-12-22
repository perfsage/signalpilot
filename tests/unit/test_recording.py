"""Record the collected evidence of an analysis and replay it offline."""

from __future__ import annotations

import gzip
import json
import stat
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.pipeline import AnalysisPipeline
from signalpilot.analysis.recording import (
    RECORDING_SCHEMA,
    Recording,
    RecordingError,
    read_recording,
    write_recording,
)
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection
from signalpilot.collectors.registry import CollectionResult
from signalpilot.config import get_settings
from signalpilot.models import (
    AnalysisWindow,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    SourceCoverage,
    Target,
)


def T(h: int, m: int = 0) -> datetime:
    return datetime(2026, 12, 22, h, m, tzinfo=timezone.utc)


WINDOW = TimeWindow(T(14), T(14, 30))
BASELINE = TimeWindow(T(13, 30), T(14))


@pytest.fixture(autouse=True)
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    yield tmp_path / "data"
    get_settings.cache_clear()


def _oom(pod: str = "api-7d9f8b6c4d-x2x9z") -> Signal:
    return Signal(
        ts=T(14, 10), source=SignalSource.KUBE_API, kind=SignalKind.OOM_KILLED,
        severity=Severity.CRITICAL,
        target=Target(kind="Pod", namespace="shop", name=pod, container="app"),
        message="Container app last terminated due to OOMKilled",
    )


def _restart(pod: str = "api-7d9f8b6c4d-x2x9z") -> Signal:
    return Signal(
        ts=T(14, 10), source=SignalSource.KUBE_API, kind=SignalKind.RESTART,
        severity=Severity.HIGH,
        target=Target(kind="Pod", namespace="shop", name=pod, container="app"),
        value=6.0, message="Container app restarted 6 times",
    )


def _cpu(ts: datetime, value: float) -> Signal:
    return Signal(
        ts=ts, source=SignalSource.PROMETHEUS, kind=SignalKind.CPU_THROTTLED,
        severity=Severity.HIGH if value > 0.3 else Severity.INFO,
        target=Target(kind="Pod", namespace="shop", name="api-1", container="app"),
        value=value, message=f"CPU throttle ratio: {value:.1%}",
    )


def _recording(**update: object) -> Recording:
    base = Recording(
        signalpilot_version="1.2.0",
        recorded_at=T(14, 31),
        namespace="shop",
        deployment="api",
        rca_signals=[_oom(), _restart()],
        window_logs="ERROR boom\n",
        sources_used=["kube_api"],
        sources_succeeded=["kube_api"],
    )
    return base.model_copy(update=update)


def _key(analysis) -> list[tuple[str, str, str, str]]:
    return sorted(
        (f.rule_id or "", f.target.kind, f.target.name, f.severity.value) for f in analysis.findings
    )


class TestFileFormat:
    @pytest.mark.parametrize("name", ["rec.json", "rec.json.gz"])
    def test_round_trip_is_private_and_lossless(self, tmp_path: Path, name: str) -> None:
        path = tmp_path / name
        recording = _recording()
        write_recording(recording, path)

        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert read_recording(path) == recording
        raw = gzip.decompress(path.read_bytes()) if name.endswith(".gz") else path.read_bytes()
        assert json.loads(raw)["schema"] == RECORDING_SCHEMA

    def test_unknown_schema_names_the_file_and_the_schema(self, tmp_path: Path) -> None:
        path = tmp_path / "rec.json"
        payload = _recording().model_dump(mode="json", by_alias=True)
        payload["schema"] = "perfsage.signalpilot.recording/9"
        path.write_text(json.dumps(payload))

        with pytest.raises(RecordingError, match=r"rec\.json.*perfsage\.signalpilot\.recording/9"):
            read_recording(path)

    def test_missing_file_is_an_explicit_error(self, tmp_path: Path) -> None:
        with pytest.raises(RecordingError, match="cannot be read"):
            read_recording(tmp_path / "absent.json")

    def test_wrong_suffix_is_refused_before_writing(self, tmp_path: Path) -> None:
        with pytest.raises(RecordingError, match=r"\.json or \.json\.gz"):
            write_recording(_recording(), tmp_path / "rec.txt")
        assert not (tmp_path / "rec.txt").exists()


class TestReplay:
    def test_replay_needs_no_cluster(self) -> None:
        with (
            patch("kubernetes.config.load_kube_config", side_effect=AssertionError("cluster used")),
            patch("kubernetes.config.load_incluster_config", side_effect=AssertionError("cluster used")),
        ):
            analysis = AnalysisPipeline().replay(_recording())

        assert ("oom_killed", "Pod", "api-7d9f8b6c4d-x2x9z", "critical") in _key(analysis)
        assert analysis.namespace == "shop"
        assert analysis.deployment == "api"

    def test_replay_does_not_write_history_or_timelines(self, data_dir: Path) -> None:
        from signalpilot.storage.analysis_store import AnalysisStore

        AnalysisPipeline().replay(_recording())
        assert not (data_dir / "timelines").exists()
        assert AnalysisStore(data_dir).list_records() == []

    def test_window_recording_keeps_window_run_id_and_coverage(self) -> None:
        window = AnalysisWindow(
            start=WINDOW.start, end=WINDOW.end,
            baseline_start=BASELINE.start, baseline_end=BASELINE.end, step_s=15,
        )
        points = [_cpu(T(13, m), v) for m, v in ((35, 0.05), (40, 0.06), (45, 0.05), (50, 0.07))]
        points += [_cpu(T(14, m), v) for m, v in ((5, 0.5), (10, 0.6), (15, 0.55), (20, 0.58))]
        recording = _recording(
            deployment=None, run_id="run-7", window=window, rca_signals=[points[5]],
            timeline_signals=points, window_logs="",
            coverage=[SourceCoverage(source="prometheus", status="ok", detail="range query, step 15s")],
        )

        analysis = AnalysisPipeline().replay(recording)

        assert analysis.window == window
        assert analysis.run_id == "run-7"
        assert [c.source for c in analysis.source_coverage] == ["prometheus"]
        assert any(r.metric == "cpu_throttled" and r.is_regression for r in analysis.regressions)
        assert any(f.rule_id == "cpu_throttled" for f in analysis.findings)


def _kube_patches():
    return (
        patch("kubernetes.config.load_incluster_config"),
        patch("kubernetes.config.load_kube_config"),
        patch("kubernetes.client.CoreV1Api"),
        patch("signalpilot.kubernetes.pod_selector.resolve_pod_selector", return_value=MagicMock()),
        patch("signalpilot.collectors.registry.CollectorRegistry.register_defaults"),
        patch("signalpilot.topology.TopologyBuilder.build"),
        patch("signalpilot.collectors.deploy.get_deploy_change", return_value=None),
    )


class TestRecordLiveAnalysis:
    def test_deploy_mode_recording_replays_to_the_same_findings(self, tmp_path: Path) -> None:
        path = tmp_path / "live.json.gz"
        collection = CollectionResult(signals=[_oom(), _restart()], succeeded=["kube_api", "events"])
        logs = ({"current": "ERROR boom\nERROR boom\n", "previous": ""}, [])
        patches = _kube_patches()
        for p in patches:
            p.start()
        try:
            with (
                patch(
                    "signalpilot.collectors.registry.CollectorRegistry.collect_all",
                    return_value=collection,
                ),
                patch(
                    "signalpilot.collectors.logs.LogsCollector.collect_combined", return_value=logs
                ),
            ):
                live = AnalysisPipeline().run(
                    AnalysisOptions(
                        namespace="shop", deployment="api", persist=False, record_to=path
                    ),
                    quiet=True,
                )
        finally:
            for p in reversed(patches):
                p.stop()

        recording = read_recording(path)
        assert recording.namespace == "shop" and recording.deployment == "api"
        assert recording.window_logs.startswith("ERROR boom")
        replayed = AnalysisPipeline().replay(recording)
        assert _key(replayed) == _key(live)
        assert _key(live)

    def test_window_mode_recording_replays_to_the_same_findings(self, tmp_path: Path) -> None:
        path = tmp_path / "window.json"
        points = [_cpu(T(13, m), v) for m, v in ((35, 0.05), (40, 0.06), (45, 0.05), (50, 0.07))]
        points += [_cpu(T(14, m), v) for m, v in ((5, 0.5), (10, 0.6), (15, 0.55), (20, 0.58))]
        collected = WindowCollection(
            window=AnalysisWindow(
                start=WINDOW.start, end=WINDOW.end,
                baseline_start=BASELINE.start, baseline_end=BASELINE.end, step_s=15,
            ),
            rca_signals=[points[5]],
            timeline_signals=points,
            baseline_logs="INFO ok\n",
            window_logs="ERROR new failure\n",
            coverage=[SourceCoverage(source="prometheus", status="ok")],
            errors=[],
            succeeded=["prometheus", "events"],
            degraded=False,
        )
        patches = _kube_patches()
        for p in patches:
            p.start()
        try:
            with patch(
                "signalpilot.analysis.window_collect.collect_for_window", return_value=collected
            ):
                live = AnalysisPipeline().run(
                    AnalysisOptions(
                        namespace="shop", window=WINDOW, run_id="run-7", persist=False,
                        record_to=path,
                    ),
                    quiet=True,
                )
        finally:
            for p in reversed(patches):
                p.stop()

        recording = read_recording(path)
        assert recording.window == collected.window
        assert recording.baseline_logs == "INFO ok\n"
        assert recording.timeline_signals == points
        replayed = AnalysisPipeline().replay(recording)
        assert _key(replayed) == _key(live)
        assert [r.metric for r in replayed.regressions] == [r.metric for r in live.regressions]

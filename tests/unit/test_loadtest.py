"""Load-test mode: Run Context validation, sampling, run lifecycle and evidence merge."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import pytest

from signalpilot.analysis.loadtest import (
    LoadTestError,
    LoadTestManager,
    SampleAccumulator,
    SampleBatch,
    SampledEvidence,
    parse_run_context,
)
from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.window import TimeWindow
from signalpilot.analysis.window_collect import WindowCollection, merge_samples
from signalpilot.models import (
    Analysis,
    AnalysisWindow,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    SourceCoverage,
    Target,
)

NOW = datetime(2026, 12, 22, 18, 0, tzinfo=timezone.utc)


def context(**update: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": "perfsage.run-context/1.0",
        "run_id": "01JFQZ8M2N4R6T8V0X2Z4B6D8F",
        "project": "checkout",
        "sut": {"k8s": {"namespace": "shop", "workloads": ["checkout"]}},
    }
    doc.update(update)
    return doc


def sig(
    kind: SignalKind,
    pod: str,
    *,
    source: SignalSource = SignalSource.KUBE_API,
    value: Optional[float] = None,
    ts: datetime = NOW,
    message: str = "m",
    labels: Optional[dict[str, str]] = None,
) -> Signal:
    return Signal(
        ts=ts, source=source, kind=kind, severity=Severity.HIGH,
        target=Target(kind="Pod", namespace="shop", name=pod, container="app"),
        value=value, message=message, labels=labels or {},
    )


class TestRunContext:
    def test_minimal_valid_context(self) -> None:
        request = parse_run_context(context())
        assert request.run_id == "01JFQZ8M2N4R6T8V0X2Z4B6D8F"
        assert request.namespace == "shop"
        assert request.deployment == "checkout"
        assert request.start is None

    def test_several_workloads_analyse_the_namespace(self) -> None:
        doc = context(sut={"k8s": {"namespace": "shop", "workloads": ["checkout", "payment"]}})
        assert parse_run_context(doc).deployment is None

    def test_unknown_fields_are_accepted(self) -> None:
        assert parse_run_context(context(x_vendor={"a": 1})).namespace == "shop"

    def test_window_start_with_offset(self) -> None:
        doc = context(window={"start": "2026-12-22T19:30:00.250+05:30", "end": None})
        request = parse_run_context(doc)
        assert request.start == datetime(2026, 12, 22, 14, 0, 0, 250000, tzinfo=timezone.utc)
        assert request.end is None

    @pytest.mark.parametrize(
        ("doc", "field"),
        [
            (context(schema="perfsage.run-context/2.0"), "schema"),
            ({k: v for k, v in context().items() if k != "run_id"}, "run_id"),
            (context(run_id=""), "run_id"),
            (context(run_id="a\nb"), "run_id"),
            ({k: v for k, v in context().items() if k != "project"}, "project"),
            (context(sut={}), "sut.k8s.namespace"),
            (context(sut={"k8s": {"namespace": "Shop!"}}), "sut.k8s.namespace"),
            (context(sut={"k8s": {"namespace": "shop", "workloads": "checkout"}}), "sut.k8s.workloads"),
            (context(schema="perfsage.run-context/1.0\n"), "schema"),
            (context(sut={"k8s": {"namespace": "shop\n"}}), "sut.k8s.namespace"),
            (context(sut={"k8s": {"namespace": "shop", "workloads": ["api\n"]}}), "sut.k8s.workloads"),
            (context(window={"start": "2026-12-22T14:00:00Z\n"}), "window.start"),
            (context(run_id="."), "run_id"),
            (context(run_id=".."), "run_id"),
            (context(window={"end": "2026-12-22T14:00:00Z"}), "window"),
            (context(window={"start": "2026-12-22T14:00:00"}), "window.start"),
            (context(window={"start": "2026-02-30T14:00:00Z"}), "window.start"),
            (
                context(window={"start": "2026-12-22T14:00:00Z", "end": "2026-12-22T13:00:00Z"}),
                "window.end",
            ),
        ],
    )
    def test_invalid_context_names_the_field(self, doc: dict[str, Any], field: str) -> None:
        with pytest.raises(LoadTestError) as info:
            parse_run_context(doc)
        assert info.value.status_code == 422
        assert f"field {field}=" in info.value.message

    def test_run_id_with_a_slash_is_rejected_because_it_cannot_be_addressed(self) -> None:
        with pytest.raises(LoadTestError, match="run_id") as info:
            parse_run_context(context(run_id="ci/repo#12"))
        assert info.value.status_code == 422

    def test_empty_context_means_no_context(self) -> None:
        assert parse_run_context(context(sut={"k8s": {"namespace": "shop", "context": ""}})).context is None

    def test_workload_names_may_contain_dots(self) -> None:
        assert parse_run_context(context(sut={"k8s": {"namespace": "shop", "workloads": ["api.v2"]}})).deployment == "api.v2"

    def test_non_object_is_rejected(self) -> None:
        with pytest.raises(LoadTestError, match="JSON object"):
            parse_run_context(["run"])


class TestAccumulator:
    def test_keeps_peaks_latest_states_and_one_copy_of_each_event(self) -> None:
        acc = SampleAccumulator(interval_s=5, max_log_bytes=1_000)
        first = {"first_seen": "2026-12-22T17:50:00+00:00", "last_seen": "2026-12-22T17:51:00+00:00"}
        later = {"first_seen": "2026-12-22T17:50:00+00:00", "last_seen": "2026-12-22T17:55:00+00:00"}
        acc.add(SampleBatch(
            signals=[
                sig(SignalKind.MEM_USAGE, "api-1", source=SignalSource.METRICS_SERVER, value=10.0),
                sig(SignalKind.RESTART, "api-1", value=1.0, ts=NOW),
                sig(SignalKind.EVENT, "api-1", source=SignalSource.EVENTS, labels=first,
                    message="BackOff: restarting (first seen a, last seen b)"),
            ],
            logs={"api-1/app": ["2026-12-22T18:00:00Z ERROR a", "2026-12-22T18:00:01Z ok"]},
            failures=[],
        ))
        acc.add(SampleBatch(
            signals=[
                sig(SignalKind.MEM_USAGE, "api-1", source=SignalSource.METRICS_SERVER, value=30.0),
                sig(SignalKind.RESTART, "api-1", value=3.0, ts=NOW + timedelta(seconds=5)),
                sig(SignalKind.EVENT, "api-1", source=SignalSource.EVENTS, labels=later,
                    message="BackOff: restarting (first seen a, last seen c)"),
            ],
            logs={"api-1/app": ["2026-12-22T18:00:01Z ok", "2026-12-22T18:00:06Z ERROR b"]},
            failures=["metrics_server: timeout"],
        ))
        evidence = acc.evidence()

        values = {(s.kind, s.value) for s in evidence.signals}
        assert (SignalKind.MEM_USAGE, 30.0) in values
        assert (SignalKind.RESTART, 3.0) in values
        events = [s for s in evidence.signals if s.kind == SignalKind.EVENT]
        assert [e.labels["last_seen"] for e in events] == ["2026-12-22T17:55:00+00:00"]
        assert evidence.logs == {"api-1/app": [
            "2026-12-22T18:00:00Z ERROR a", "2026-12-22T18:00:01Z ok", "2026-12-22T18:00:06Z ERROR b",
        ]}
        assert evidence.samples == 2
        assert evidence.failures == ["metrics_server: timeout"]

    def test_readings_after_the_cutoff_do_not_replace_those_before_it(self) -> None:
        acc = SampleAccumulator(interval_s=5, max_log_bytes=1_000)
        before, after = NOW - timedelta(minutes=5), NOW + timedelta(minutes=20)
        acc.add(SampleBatch(signals=[
            sig(SignalKind.OOM_KILLED, "api-x", ts=before),
            sig(SignalKind.CPU_USAGE, "api-y", source=SignalSource.METRICS_SERVER, value=3.0, ts=before),
        ], logs={}, failures=[]), read_at=before)
        acc.add(SampleBatch(signals=[
            sig(SignalKind.OOM_KILLED, "api-x", ts=after, message="still OOMKilled"),
            sig(SignalKind.CPU_USAGE, "api-y", source=SignalSource.METRICS_SERVER, value=4.0, ts=after),
        ], logs={}, failures=[]), read_at=after)

        cut = acc.evidence(cutoff=NOW)
        assert {(s.kind, s.target.name, s.value, s.ts) for s in cut.signals} == {
            (SignalKind.OOM_KILLED, "api-x", None, before),
            (SignalKind.CPU_USAGE, "api-y", 3.0, before),
        }
        assert cut.samples == 1 and cut.first_sample == before
        whole = acc.evidence()
        assert {(s.kind, s.value, s.ts) for s in whole.signals} == {
            (SignalKind.OOM_KILLED, None, after), (SignalKind.CPU_USAGE, 4.0, after),
        }
        assert whole.samples == 2

    def test_rising_levels_do_not_use_up_the_signal_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from signalpilot.analysis import loadtest

        monkeypatch.setattr(loadtest, "MAX_SAMPLED_SIGNALS", 20)
        monkeypatch.setattr(loadtest, "MAX_SAMPLE_HISTORY", 50)
        acc = SampleAccumulator(interval_s=5, max_log_bytes=1_000)
        for i in range(200):
            at = NOW + timedelta(seconds=5 * i)
            acc.add(SampleBatch(signals=[
                sig(SignalKind.MEM_USAGE, f"api-{n}", source=SignalSource.METRICS_SERVER, value=float(i), ts=at)
                for n in range(10)
            ], logs={}, failures=[]), read_at=at)
        late = NOW + timedelta(seconds=1000)
        acc.add(SampleBatch(signals=[sig(SignalKind.OOM_KILLED, "api-new", ts=late)], logs={}, failures=[]),
                read_at=late)

        evidence = acc.evidence()
        assert any(s.kind == SignalKind.OOM_KILLED and s.target.name == "api-new" for s in evidence.signals)
        peaks = {s.target.name: s.value for s in evidence.signals if s.kind == SignalKind.MEM_USAGE}
        assert peaks == {f"api-{n}": 199.0 for n in range(10)}
        assert not any("limit" in f for f in evidence.failures)

    def test_spent_history_keeps_the_first_reading_and_says_so(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from signalpilot.analysis import loadtest

        monkeypatch.setattr(loadtest, "MAX_SAMPLE_HISTORY", 0)
        acc = SampleAccumulator(interval_s=5, max_log_bytes=1_000)
        for minutes, restarts in ((-5, 3.0), (5, 6.0), (10, 9.0)):
            at = NOW + timedelta(minutes=minutes)
            acc.add(SampleBatch(signals=[sig(SignalKind.RESTART, "api-x", value=restarts, ts=at)],
                                logs={}, failures=[]), read_at=at)
        cut = acc.evidence(cutoff=NOW)
        assert [(s.kind, s.value) for s in cut.signals] == [(SignalKind.RESTART, 3.0)]
        assert [(s.kind, s.value) for s in acc.evidence().signals] == [(SignalKind.RESTART, 9.0)]
        assert any("sample history limit" in f for f in cut.failures)
        assert not any("sample history limit" in f for f in acc.evidence().failures), "no earlier end"

    def test_sampling_covers_the_window_only_if_it_began_before_the_end(self) -> None:
        empty = SampledEvidence(signals=[], logs={}, samples=0, interval_s=10, failures=[])
        assert not empty.covers(WINDOW)
        late = SampledEvidence(
            signals=[], logs={}, samples=3, interval_s=10, failures=[], first_sample=NOW + timedelta(minutes=1)
        )
        assert not late.covers(WINDOW)
        on_time = SampledEvidence(
            signals=[], logs={}, samples=3, interval_s=10, failures=[], first_sample=NOW - timedelta(minutes=9)
        )
        assert on_time.covers(WINDOW)

    def test_log_budget_is_reported_when_reached(self) -> None:
        acc = SampleAccumulator(interval_s=5, max_log_bytes=40)
        acc.add(SampleBatch(signals=[], logs={"p/c": ["x" * 30, "y" * 30]}, failures=[]))
        evidence = acc.evidence()
        assert evidence.logs == {"p/c": ["x" * 30]}
        assert any("40-byte limit" in f for f in evidence.failures)


class FakeSampler:
    def __init__(self) -> None:
        self.calls = 0

    def sample(self, since_seconds: int) -> SampleBatch:
        self.calls += 1
        return SampleBatch(
            signals=[sig(SignalKind.OOM_KILLED, "api-old")],
            logs={"api-old/app": [f"2026-12-22T18:00:0{self.calls % 10}Z ERROR {self.calls}"]},
            failures=[],
        )


class Recorder:
    def __init__(self, error: Optional[Exception] = None) -> None:
        self.options: list[AnalysisOptions] = []
        self.done = threading.Event()
        self.error = error

    def __call__(self, options: AnalysisOptions) -> Analysis:
        self.options.append(options)
        self.done.set()
        if self.error is not None:
            raise self.error
        return Analysis(id=options.analysis_id or "x", ts=NOW, namespace=options.namespace, deploy_change=None)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def wait_for(predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        time.sleep(0.01)


def manager(sampler: FakeSampler, analyse: Recorder, clock: Clock, **kwargs: Any) -> LoadTestManager:
    return LoadTestManager(
        sampler_factory=lambda ns, dep: sampler, analyse=analyse, interval_s=0.01, now=clock, **kwargs
    )


class TestManager:
    def test_run_lifecycle_samples_then_analyses_its_window(self) -> None:
        sampler, analyse, clock = FakeSampler(), Recorder(), Clock()
        mgr = manager(sampler, analyse, clock)

        run, created = mgr.start(context())
        assert created and run.state == "running" and run.analysis_id is None
        wait_for(lambda: sampler.calls >= 3)
        clock.now = NOW + timedelta(minutes=10)
        ended = mgr.end(run.run_id, None)
        assert ended.state in ("analysing", "done") and ended.analysis_id
        assert analyse.done.wait(5)
        wait_for(lambda: mgr.get(run.run_id).state == "done")

        options = analyse.options[0]
        assert options.window == TimeWindow(NOW, NOW + timedelta(minutes=10))
        assert options.run_id == run.run_id
        assert options.analysis_id == ended.analysis_id
        assert options.namespace == "shop" and options.deployment == "checkout"
        assert options.samples is not None and options.samples.samples >= 3
        calls = sampler.calls
        time.sleep(0.05)
        assert sampler.calls == calls, "sampling must stop when the run ends"
        assert mgr.get(run.run_id).status() == {
            "run_id": run.run_id, "state": "done", "analysis_id": ended.analysis_id, "error": None,
        }

    def test_repeating_start_and_end_is_idempotent(self) -> None:
        sampler, analyse, clock = FakeSampler(), Recorder(), Clock()
        mgr = manager(sampler, analyse, clock)
        run, _ = mgr.start(context())
        again, created = mgr.start(context())
        assert again is run and not created
        clock.now = NOW + timedelta(minutes=1)
        first = mgr.end(run.run_id, {"end": "2026-12-22T18:00:30Z"}).analysis_id
        assert mgr.end(run.run_id, None).analysis_id == first
        assert analyse.done.wait(5)
        assert analyse.options[0].window == TimeWindow(NOW, NOW + timedelta(seconds=30))

    def test_same_run_id_for_another_namespace_conflicts(self) -> None:
        mgr = manager(FakeSampler(), Recorder(), Clock())
        mgr.start(context())
        with pytest.raises(LoadTestError) as info:
            mgr.start(context(sut={"k8s": {"namespace": "other"}}))
        assert info.value.status_code == 409

    def test_active_runs_are_limited(self) -> None:
        mgr = manager(FakeSampler(), Recorder(), Clock(), max_active=1)
        mgr.start(context())
        with pytest.raises(LoadTestError) as info:
            mgr.start(context(run_id="second"))
        assert info.value.status_code == 429

    def test_unknown_run_is_404(self) -> None:
        with pytest.raises(LoadTestError) as info:
            manager(FakeSampler(), Recorder(), Clock()).get("nope")
        assert info.value.status_code == 404

    @pytest.mark.parametrize(
        ("body", "message"),
        [
            ({"end": "2026-12-22T17:59:00Z"}, "not after the run start"),
            ({"end": "2026-12-22T19:00:00Z"}, "in the future"),
            ({"end": "yesterday"}, "field end="),
            (["now"], "End body must be empty"),
        ],
    )
    def test_bad_end_is_rejected_and_the_run_keeps_running(
        self, body: dict[str, str], message: str
    ) -> None:
        clock = Clock()
        mgr = manager(FakeSampler(), Recorder(), clock)
        run, _ = mgr.start(context())
        clock.now = NOW + timedelta(minutes=5)
        with pytest.raises(LoadTestError, match=message) as info:
            mgr.end(run.run_id, body)
        assert info.value.status_code == 422
        assert mgr.get(run.run_id).state == "running"

    def test_end_body_may_carry_unknown_fields(self) -> None:
        clock, analyse = Clock(), Recorder()
        mgr = manager(FakeSampler(), analyse, clock)
        run, _ = mgr.start(context())
        clock.now = NOW + timedelta(minutes=5)
        mgr.end(run.run_id, {"end": "2026-12-22T18:01:00Z", "producer": "jmeter"})
        assert analyse.done.wait(5)
        assert analyse.options[0].window == TimeWindow(NOW, NOW + timedelta(minutes=1))

    def test_an_abandoned_run_fails_at_the_limit_and_frees_its_slot(self) -> None:
        clock = Clock()
        sampler = FakeSampler()
        mgr = manager(sampler, Recorder(), clock, max_active=1)
        run, _ = mgr.start(context())
        wait_for(lambda: sampler.calls >= 1)
        clock.now = NOW + timedelta(hours=25)
        wait_for(lambda: mgr.get(run.run_id).state == "failed")
        assert "was not ended within 1 day" in (mgr.get(run.run_id).error or "")
        assert mgr.get(run.run_id).accumulator.evidence().samples == 0
        assert mgr.end(run.run_id, None).state == "failed"
        second, created = mgr.start(context(run_id="second", window={"start": clock.now.isoformat()}))
        assert created and second.state == "running"

    def test_samples_are_released_after_the_analysis(self) -> None:
        clock, sampler = Clock(), FakeSampler()
        mgr = manager(sampler, Recorder(), clock)
        run, _ = mgr.start(context())
        wait_for(lambda: sampler.calls >= 2)
        clock.now = NOW + timedelta(minutes=1)
        mgr.end(run.run_id, None)
        wait_for(lambda: mgr.get(run.run_id).state == "done")
        assert mgr.get(run.run_id).accumulator.evidence().samples == 0

    @pytest.mark.parametrize(("active", "accepted"), [("lab", True), ("prod", False), (None, True)])
    def test_the_run_context_cluster_must_be_the_one_sampled(
        self, active: Optional[str], accepted: bool
    ) -> None:
        mgr = manager(FakeSampler(), Recorder(), Clock(), active_context=lambda: active)
        doc = context(sut={"k8s": {"namespace": "shop", "context": "lab"}})
        if accepted:
            assert mgr.start(doc)[1]
        else:
            with pytest.raises(LoadTestError, match="sut.k8s.context") as info:
                mgr.start(doc)
            assert info.value.status_code == 422

    def test_run_longer_than_the_maximum_window_cannot_be_analysed(self) -> None:
        clock = Clock()
        mgr = manager(FakeSampler(), Recorder(), clock)
        run, _ = mgr.start(context())
        clock.now = NOW + timedelta(hours=25)
        with pytest.raises(LoadTestError, match="longest window"):
            mgr.end(run.run_id, None)

    def test_start_far_in_the_past_is_rejected(self) -> None:
        mgr = manager(FakeSampler(), Recorder(), Clock())
        with pytest.raises(LoadTestError, match="signalpilot analyze --window"):
            mgr.start(context(window={"start": "2026-12-20T18:00:00Z"}))

    def test_failed_analysis_is_reported_with_its_reason(self) -> None:
        clock = Clock()
        analyse = Recorder(error=RuntimeError("Error loading kubeconfig: no such file"))
        mgr = manager(FakeSampler(), analyse, clock)
        run, _ = mgr.start(context())
        clock.now = NOW + timedelta(minutes=1)
        mgr.end(run.run_id, None)
        wait_for(lambda: mgr.get(run.run_id).state == "failed")
        assert mgr.get(run.run_id).error == "Error loading kubeconfig: no such file"

    def test_sampler_that_cannot_start_fails_the_run_and_frees_its_slot(self) -> None:
        clock, analyse = Clock(), Recorder()

        def broken(ns: str, dep: Optional[str]) -> FakeSampler:
            raise RuntimeError("no kubeconfig")

        mgr = LoadTestManager(
            sampler_factory=broken, analyse=analyse, interval_s=0.01, now=clock, max_active=1
        )
        run, _ = mgr.start(context())
        wait_for(lambda: mgr.get(run.run_id).state == "failed")
        assert mgr.get(run.run_id).error == "sampling could not start: no kubeconfig"
        assert mgr.end(run.run_id, None).state == "failed"
        assert not analyse.options
        assert mgr.start(context(run_id="second"))[1]

    def test_an_end_near_the_server_time_keeps_the_last_readings(self) -> None:
        """A producer clock slightly behind the server's must not drop the run's last readings."""
        clock, analyse = Clock(), Recorder()
        sampler = FakeSampler()
        mgr = manager(sampler, analyse, clock)
        run, _ = mgr.start(context())
        wait_for(lambda: sampler.calls >= 1)
        clock.now = NOW + timedelta(minutes=10)
        calls = sampler.calls
        wait_for(lambda: sampler.calls >= calls + 2)
        mgr.end(run.run_id, {"end": "2026-12-22T18:09:30Z"})
        assert analyse.done.wait(5)
        samples = analyse.options[0].samples
        assert samples is not None and samples.samples >= calls + 2
        window = TimeWindow(NOW, NOW + timedelta(minutes=9, seconds=30))
        assert analyse.options[0].window == window
        last = sig(SignalKind.OOM_KILLED, "api-last", ts=NOW + timedelta(minutes=10))
        merged = merge_samples(
            collection(), SampledEvidence(**{**samples.__dict__, "signals": [last]}), window, "shop"
        )
        assert any(s.target.name == "api-last" for s in merged.rca_signals), "the cutoff, not window.end, decides"

    def test_an_earlier_explicit_end_uses_only_readings_up_to_it(self) -> None:
        clock, analyse = Clock(), Recorder()
        reads: list[datetime] = []

        class TimedSampler(FakeSampler):
            def sample(self, since_seconds: int) -> SampleBatch:
                reads.append(clock.now)
                return super().sample(since_seconds)

        sampler = TimedSampler()
        mgr = manager(sampler, analyse, clock)
        run, _ = mgr.start(context())
        wait_for(lambda: sampler.calls >= 2)
        clock.now = NOW + timedelta(minutes=30)
        wait_for(lambda: reads[-1] == clock.now)
        mgr.end(run.run_id, {"end": "2026-12-22T18:01:00Z"})
        assert analyse.done.wait(5)
        samples = analyse.options[0].samples
        assert samples is not None
        assert samples.samples == sum(1 for r in reads if r <= NOW + timedelta(minutes=1, seconds=0.01))
        assert samples.first_sample == NOW


WINDOW = TimeWindow(NOW - timedelta(minutes=10), NOW)


def collection(**update: Any) -> WindowCollection:
    base = WindowCollection(
        window=AnalysisWindow(
            start=WINDOW.start, end=WINDOW.end, baseline_start=WINDOW.start - timedelta(minutes=10),
            baseline_end=WINDOW.start, step_s=15,
        ),
        rca_signals=[
            sig(SignalKind.MEM_USAGE, "api-new", source=SignalSource.METRICS_SERVER, value=5.0),
            sig(SignalKind.RESTART, "api-new", value=1.0),
        ],
        timeline_signals=[],
        baseline_logs="",
        window_logs="INFO new pod up",
        coverage=[SourceCoverage(source="logs", status="ok")],
        errors=[],
        succeeded=["kube_api"],
        degraded=False,
        log_containers=("api-new/app",),
    )
    return base.__class__(**{**base.__dict__, **update})


class TestMergeSamples:
    def test_adds_gone_pods_peaks_events_and_logs(self) -> None:
        in_window = NOW - timedelta(minutes=5)
        event_labels = {"first_seen": in_window.isoformat(), "last_seen": in_window.isoformat()}
        samples = SampledEvidence(
            signals=[
                sig(SignalKind.OOM_KILLED, "api-old", ts=in_window),
                sig(SignalKind.RESTART, "api-new", value=0.0, ts=in_window),
                sig(SignalKind.MEM_USAGE, "api-new", source=SignalSource.METRICS_SERVER, value=50.0),
                sig(SignalKind.EVENT, "api-old", source=SignalSource.EVENTS, ts=in_window,
                    labels=event_labels, message="Killing: OOM"),
            ],
            logs={
                "api-old/app": [
                    f"{in_window.isoformat()} ERROR java.lang.OutOfMemoryError",
                    f"{(NOW + timedelta(minutes=5)).isoformat()} ERROR after the window",
                ],
                "api-new/app": [f"{in_window.isoformat()} INFO duplicate of the final read"],
            },
            samples=60,
            interval_s=10,
            failures=[],
        )

        merged = merge_samples(collection(), samples, WINDOW, "shop")

        kinds = {(s.kind, s.target.name, s.value) for s in merged.rca_signals}
        assert (SignalKind.OOM_KILLED, "api-old", None) in kinds
        assert (SignalKind.MEM_USAGE, "api-new", 50.0) in kinds
        assert (SignalKind.MEM_USAGE, "api-new", 5.0) not in kinds
        assert (SignalKind.RESTART, "api-new", 1.0) in kinds, "the final reading wins for states"
        assert (SignalKind.RESTART, "api-new", 0.0) not in kinds
        assert any(s.kind == SignalKind.EVENT and s.target.name == "api-old" for s in merged.rca_signals)
        assert any(
            s.kind == SignalKind.LOG_ERROR_RATE and s.target.name == "api-old" and s.value == 1.0
            for s in merged.rca_signals
        )
        assert merged.window_logs == "INFO new pod up\nERROR java.lang.OutOfMemoryError"
        assert merged.incomplete_window_logs == "ERROR java.lang.OutOfMemoryError"
        assert merged.timeline_signals == []
        loadtest = merged.coverage[-1]
        assert loadtest.source == "loadtest" and loadtest.status == "ok"
        assert "60 sample(s) every 10s" in loadtest.detail
        assert "1 pod(s) seen only while sampling" in loadtest.detail
        assert "logs of 1 container(s)" in loadtest.detail

    def test_readings_taken_after_the_window_are_left_out(self) -> None:
        samples = SampledEvidence(
            signals=[sig(SignalKind.OOM_KILLED, "api-late", ts=NOW + timedelta(minutes=3))],
            logs={}, samples=5, interval_s=10, failures=[],
        )
        merged = merge_samples(collection(), samples, WINDOW, "shop")
        assert all(s.target.name != "api-late" for s in merged.rca_signals)

    def test_sampling_that_began_after_the_window_start_is_partial(self) -> None:
        samples = SampledEvidence(
            signals=[], logs={}, samples=5, interval_s=10, failures=[],
            first_sample=WINDOW.start + timedelta(minutes=4),
        )
        loadtest = merge_samples(collection(), samples, WINDOW, "shop").coverage[-1]
        assert loadtest.status == "partial"
        assert "sampling began 240s after the window start" in loadtest.detail

    def test_no_samples_is_failed_coverage(self) -> None:
        samples = SampledEvidence(
            signals=[], logs={}, samples=0, interval_s=10, failures=["sampling could not start: x"]
        )
        merged = merge_samples(collection(), samples, WINDOW, "shop")
        assert merged.coverage[-1].status == "failed"
        assert "sampling could not start: x" in merged.coverage[-1].detail
        assert merged.rca_signals == collection().rca_signals

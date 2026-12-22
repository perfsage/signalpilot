"""Load-test mode: sample the cluster while a run is active, then analyse the run window.

A producer (a load-test listener, a CI job) announces a run with its Run Context and ends it
later. In between, current-state sources (pods, events, metrics-server, kubelet stats,
endpoints) and container logs are sampled every few seconds, so evidence from pods that are
replaced, evicted or restarted during the run is still there when the window is analysed.
"""

from __future__ import annotations

import logging
import math
import re
import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Literal, Optional, Protocol

from signalpilot.analysis.window import FUTURE_TOLERANCE, MAX_WINDOW, TimeWindow
from signalpilot.models import Analysis, Signal, SignalKind, SignalSource

logger = logging.getLogger(__name__)

# \Z, not $: "$" also matches before a trailing newline.
RUN_CONTEXT_SCHEMA_RE = re.compile(r"^perfsage\.run-context/1\.(0|[1-9][0-9]*)\Z")
_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
# DNS-1123 subdomain: Deployment and other workload names may contain dots.
_WORKLOAD_RE = re.compile(r"^(?=.{1,253}\Z)[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*\Z")
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:"
    r"([0-5][0-9]|60)(\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])\Z"
)
MAX_RUN_ID_LENGTH = 200
# Signals of these kinds are levels; the run's peak is what matters.
PEAK_KINDS = frozenset({
    SignalKind.CPU_USAGE,
    SignalKind.MEM_USAGE,
    SignalKind.MEM_WORKING_SET,
    SignalKind.DISK_PRESSURE,
})
# Distinct series (pod state, level, event) kept per run.
MAX_SAMPLED_SIGNALS = 50_000
# Readings kept beyond the first of each series (state changes, new peaks); once spent, the
# newest reading replaces the last kept one, so only the precision of an earlier end degrades.
MAX_SAMPLE_HISTORY = 50_000

RunState = Literal["running", "analysing", "done", "failed"]


class LoadTestError(Exception):
    """A load-test request cannot be served; ``status_code`` is the HTTP status to answer with."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class SampleBatch:
    """One reading of the cluster."""

    signals: list[Signal]
    # "pod/container" -> redacted log lines with their RFC 3339 timestamp prefix
    logs: dict[str, list[str]]
    failures: list[str]


@dataclass(frozen=True)
class SampledEvidence:
    """Everything sampled during a run, ready to be merged into the window analysis."""

    signals: list[Signal]
    logs: dict[str, list[str]]
    samples: int
    interval_s: float
    failures: list[str]
    first_sample: Optional[datetime] = None
    # Server time up to which readings count for the run; None means up to window end + interval.
    cutoff: Optional[datetime] = None

    def covers(self, window: TimeWindow) -> bool:
        """True when sampling began before the window ended (late readings say nothing about it)."""
        return (
            self.samples > 0
            and self.first_sample is not None
            and self.first_sample <= window.end + timedelta(seconds=self.interval_s)
        )


def _state_key(signal: Signal) -> tuple[str, str, str, str, str]:
    return (
        signal.source.value, signal.kind.value, signal.target.kind, signal.target.name,
        signal.target.container or "",
    )


def event_key(signal: Signal) -> tuple[str, str, str, str]:
    """An event is the same event across readings while its first occurrence and text agree."""
    message = signal.message.split(" (first seen ", 1)[0]
    return (signal.target.kind, signal.target.name, signal.labels.get("first_seen", ""), message)


_Reading = tuple[datetime, Signal]


class SampleAccumulator:
    """Thread-safe store of samples, bounded in signals and log bytes.

    Each reading keeps the time it was taken, so the evidence for a run that ended earlier
    than sampling stopped (an explicit end) uses only what was read up to that end: states
    are kept where they change, levels where they reach a new peak.
    """

    def __init__(self, interval_s: float, max_log_bytes: int) -> None:
        self._lock = threading.Lock()
        self._interval_s = interval_s
        self._max_log_bytes = max_log_bytes
        self._log_bytes = 0
        self._reads: list[datetime] = []
        self._series = 0
        self._history = 0
        self._peaks: dict[tuple[str, str, str, str, str], list[_Reading]] = {}
        self._states: dict[tuple[str, str, str, str, str], list[_Reading]] = {}
        self._events: dict[tuple[str, str, str, str], Signal] = {}
        self._logs: dict[str, dict[str, None]] = {}
        self._failures: list[str] = []
        self._dropped_logs = False
        self._dropped_signals = False
        self._history_full = False

    def add(self, batch: SampleBatch, read_at: Optional[datetime] = None) -> None:
        """Store one reading; *read_at* is when it was taken (now when not given)."""
        at = read_at or _utcnow()
        with self._lock:
            self._reads.append(at)
            for signal in batch.signals:
                self._add_signal(signal, at)
            for key, lines in batch.logs.items():
                seen = self._logs.setdefault(key, {})
                for line in lines:
                    if line in seen:
                        continue
                    size = len(line.encode("utf-8", errors="replace")) + 1
                    if self._log_bytes + size > self._max_log_bytes:
                        self._dropped_logs = True
                        break
                    seen[line] = None
                    self._log_bytes += size
            for failure in batch.failures:
                if failure not in self._failures and len(self._failures) < 20:
                    self._failures.append(failure)

    def add_failure(self, failure: str) -> None:
        with self._lock:
            if failure not in self._failures and len(self._failures) < 20:
                self._failures.append(failure)

    def _new_series(self) -> bool:
        if self._series >= MAX_SAMPLED_SIGNALS:
            self._dropped_signals = True
            return False
        self._series += 1
        return True

    def _add_signal(self, signal: Signal, at: datetime) -> None:
        if signal.source == SignalSource.EVENTS:
            key = event_key(signal)
            known = self._events.get(key)
            if known is None and not self._new_series():
                return
            if known is None or signal.labels.get("last_seen", "") >= known.labels.get("last_seen", ""):
                self._events[key] = signal
            return
        key = _state_key(signal)
        peak = signal.kind in PEAK_KINDS and signal.value is not None
        table = self._peaks if peak else self._states
        history = table.get(key)
        if history is None:
            if self._new_series():
                table[key] = [(at, signal)]
            return
        last = history[-1][1]
        if peak and (signal.value or 0.0) <= (last.value or 0.0):
            return
        if not peak and (signal.value, signal.severity, signal.message) == (
            last.value, last.severity, last.message
        ):
            return
        if self._history < MAX_SAMPLE_HISTORY or len(history) == 1:
            # The first reading of a series is never replaced: an earlier end may need it.
            self._history += 1
            history.append((at, signal))
        else:
            self._history_full = True
            history[-1] = (at, signal)

    def evidence(self, cutoff: Optional[datetime] = None) -> SampledEvidence:
        """What was read up to *cutoff* (everything when None): the last state, the highest level."""
        with self._lock:
            failures = list(self._failures)
            if self._dropped_logs:
                failures.append(f"sampled logs reached the {self._max_log_bytes}-byte limit")
            if self._dropped_signals:
                failures.append(f"sampled signals reached the {MAX_SAMPLED_SIGNALS}-signal limit")
            if self._history_full and cutoff is not None and self._reads and max(self._reads) > cutoff:
                # Only an earlier end needs the readings that were replaced.
                failures.append(
                    f"sample history limit ({MAX_SAMPLE_HISTORY} readings) reached; "
                    "readings near an earlier end are approximate"
                )
            reads = [at for at in self._reads if cutoff is None or at <= cutoff]
            signals: list[Signal] = []
            for history in (*self._states.values(), *self._peaks.values()):
                kept = [signal for at, signal in history if cutoff is None or at <= cutoff]
                if kept:
                    signals.append(kept[-1])
            return SampledEvidence(
                signals=[*signals, *self._events.values()],
                logs={key: list(lines) for key, lines in self._logs.items()},
                samples=len(reads),
                interval_s=self._interval_s,
                failures=failures,
                first_sample=min(reads) if reads else None,
                cutoff=cutoff,
            )


class Sampler(Protocol):
    def sample(self, since_seconds: int) -> SampleBatch: ...


SamplerFactory = Callable[[str, Optional[str]], Sampler]
Analyse = Callable[..., Analysis]


class ClusterSampler:
    """Reads the current-state sources and recent container logs of one namespace."""

    def __init__(self, namespace: str, deployment: Optional[str], settings: Any) -> None:
        from signalpilot.collectors.logs import LogsCollector
        from signalpilot.collectors.registry import CollectorRegistry

        self._namespace = namespace
        self._deployment = deployment
        self._settings = settings
        self._registry = CollectorRegistry(settings)
        self._registry.register_defaults(include_logs=False)
        self._logs = LogsCollector(settings, tail_lines=settings.log_tail_lines)

    def sample(self, since_seconds: int) -> SampleBatch:
        from signalpilot.kubernetes.pod_selector import resolve_pod_selector

        # Re-resolved every time: the pods of a deployment change during a run.
        selector = resolve_pod_selector(self._namespace, self._deployment, settings=self._settings)
        result = self._registry.collect_all(
            self._namespace,
            self._deployment,
            require_core=False,
            pod_selector=selector,
            exclude=frozenset({"prometheus"}),
        )
        failures = list(result.errors)
        try:
            logs, log_failures = self._logs.read_recent(
                self._namespace, self._deployment, selector, since_seconds
            )
            failures.extend(log_failures)
        except Exception as exc:
            logs = {}
            failures.append(f"logs: {exc}")
        return SampleBatch(signals=list(result.signals), logs=logs, failures=failures)


@dataclass(frozen=True)
class RunRequest:
    """The parts of a Run Context that load-test mode uses."""

    run_id: str
    namespace: str
    deployment: Optional[str]
    start: Optional[datetime]
    end: Optional[datetime]
    context: Optional[str] = None


def _field_error(path: str, value: object, reason: str) -> LoadTestError:
    shown = repr(value)
    if len(shown) > 120:
        shown = shown[:120] + "…"
    return LoadTestError(422, f"Run Context field {path}={shown}: {reason}")


def _parse_rfc3339(path: str, value: object) -> datetime:
    if not isinstance(value, str) or not _RFC3339_RE.match(value):
        raise _field_error(path, value, "must be an RFC 3339 timestamp with a UTC offset")
    try:
        parsed = datetime.fromisoformat(value.replace("z", "Z"))
    except ValueError as exc:
        raise _field_error(path, value, f"is not a valid date: {exc}") from exc
    return parsed.astimezone(timezone.utc)


def parse_run_context(payload: object) -> RunRequest:
    """Validate a Run Context v1 document for load-test mode."""
    if not isinstance(payload, dict):
        raise LoadTestError(422, f"Run Context must be a JSON object, got {type(payload).__name__}")
    schema = payload.get("schema")
    if not isinstance(schema, str) or not RUN_CONTEXT_SCHEMA_RE.match(schema):
        raise _field_error("schema", schema, "must be perfsage.run-context/1.x")
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        raise _field_error("run_id", run_id, "is required and must be a non-empty string")
    if len(run_id) > MAX_RUN_ID_LENGTH or any(ord(c) < 32 or ord(c) == 127 for c in run_id):
        raise _field_error(
            "run_id", run_id, f"must be at most {MAX_RUN_ID_LENGTH} printable characters"
        )
    if "/" in run_id or run_id in (".", ".."):
        raise _field_error(
            "run_id", run_id,
            "must not contain '/' or be '.' or '..': the run is addressed as /api/loadtest/runs/{run_id}",
        )
    project = payload.get("project")
    if not isinstance(project, str) or not project:
        raise _field_error("project", project, "is required and must be a non-empty string")
    sut = payload.get("sut")
    k8s = sut.get("k8s") if isinstance(sut, dict) else None
    namespace = k8s.get("namespace") if isinstance(k8s, dict) else None
    if not isinstance(namespace, str) or not _NAME_RE.match(namespace):
        raise _field_error(
            "sut.k8s.namespace", namespace, "is required and must be a Kubernetes namespace name"
        )
    workloads = k8s.get("workloads", []) if isinstance(k8s, dict) else []
    if not isinstance(workloads, list) or not all(
        isinstance(w, str) and _WORKLOAD_RE.match(w) for w in workloads
    ):
        raise _field_error("sut.k8s.workloads", workloads, "must be a list of workload names")
    kube_context = k8s.get("context") if isinstance(k8s, dict) else None
    if kube_context is not None and not isinstance(kube_context, str):
        raise _field_error("sut.k8s.context", kube_context, "must be a string")
    window = payload.get("window")
    start = end = None
    if window is not None:
        if not isinstance(window, dict) or "start" not in window:
            raise _field_error("window", window, "must be an object with a start")
        start = _parse_rfc3339("window.start", window["start"])
        if window.get("end") is not None:
            end = _parse_rfc3339("window.end", window["end"])
            if end < start:
                raise _field_error("window.end", window["end"], "is before window.start")
    return RunRequest(
        run_id=run_id,
        namespace=namespace,
        # One workload scopes the analysis; several mean the whole namespace.
        deployment=workloads[0] if len(workloads) == 1 else None,
        start=start,
        end=end,
        context=kube_context or None,
    )


@dataclass
class LoadTestRun:
    """One announced load-test run."""

    run_id: str
    namespace: str
    deployment: Optional[str]
    start: datetime
    context_end: Optional[datetime]
    accumulator: SampleAccumulator
    state: RunState = "running"
    analysis_id: Optional[str] = None
    error: Optional[str] = None
    end: Optional[datetime] = None
    # Readings taken up to this server time are evidence for the run.
    cutoff: Optional[datetime] = None
    stop: threading.Event = field(default_factory=threading.Event)
    sampler_thread: Optional[threading.Thread] = None

    def status(self) -> dict[str, Optional[str]]:
        return {
            "run_id": self.run_id,
            "state": self.state,
            "analysis_id": self.analysis_id,
            "error": self.error,
        }


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class LoadTestManager:
    """Keeps the announced runs, samples active ones and analyses ended ones."""

    def __init__(
        self,
        *,
        sampler_factory: SamplerFactory,
        analyse: Analyse,
        interval_s: float,
        max_log_bytes: int = 10 * 1024 * 1024,
        max_active: int = 4,
        max_kept: int = 100,
        now: Callable[[], datetime] = _utcnow,
        active_context: Callable[[], Optional[str]] = lambda: None,
    ) -> None:
        """*active_context* names the kubeconfig context that is sampled (None when unknown)."""
        if interval_s <= 0:
            raise ValueError(f"loadtest sample interval must be positive, got {interval_s}")
        self._sampler_factory = sampler_factory
        self._analyse = analyse
        self._interval_s = interval_s
        self._max_log_bytes = max_log_bytes
        self._max_active = max_active
        self._max_kept = max_kept
        self._now = now
        self._active_context = active_context
        self._lock = threading.Lock()
        self._runs: OrderedDict[str, LoadTestRun] = OrderedDict()

    def start(self, context: object) -> tuple[LoadTestRun, bool]:
        """Register the run in *context* and start sampling. Returns (run, created)."""
        request = parse_run_context(context)
        if request.context is not None:
            active = self._active_context()
            if active is not None and active != request.context:
                raise _field_error(
                    "sut.k8s.context", request.context,
                    f"is not the cluster this server samples (kubeconfig context {active!r})",
                )
        now = self._now()
        start = request.start or now
        if start > now + FUTURE_TOLERANCE:
            raise LoadTestError(
                422, f"Run Context window.start {start.isoformat()} is in the future (now is {now.isoformat()})"
            )
        if now - start > MAX_WINDOW:
            raise LoadTestError(
                422,
                f"Run Context window.start {start.isoformat()} is more than {MAX_WINDOW} ago; "
                "analyse it with signalpilot analyze --window instead",
            )
        with self._lock:
            existing = self._runs.get(request.run_id)
            if existing is not None:
                if existing.namespace != request.namespace:
                    raise LoadTestError(
                        409,
                        f"run_id {request.run_id!r} is already registered for namespace "
                        f"{existing.namespace!r}, not {request.namespace!r}",
                    )
                return existing, False
            active = sum(1 for r in self._runs.values() if r.state == "running")
            if active >= self._max_active:
                raise LoadTestError(
                    429, f"{active} load-test runs are already being sampled (limit {self._max_active})"
                )
            run = LoadTestRun(
                run_id=request.run_id,
                namespace=request.namespace,
                deployment=request.deployment,
                start=start,
                context_end=request.end,
                accumulator=SampleAccumulator(self._interval_s, self._max_log_bytes),
            )
            self._runs[run.run_id] = run
            self._evict_locked()
        thread = threading.Thread(
            target=self._sample_loop, args=(run,), name=f"loadtest-sampler-{run.run_id[:40]}",
            daemon=True,
        )
        run.sampler_thread = thread
        thread.start()
        return run, True

    def get(self, run_id: str) -> LoadTestRun:
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise LoadTestError(404, f"No load-test run with run_id {run_id!r}")
        return run

    def end(self, run_id: str, body: object) -> LoadTestRun:
        """End the run, stop sampling and analyse its window in the background."""
        run = self.get(run_id)
        with self._lock:
            if run.state != "running":
                return run
            end = self._end_time(run, body)
            now = self._now()
            # An end close to the server's time is "now" by another clock: keep the last
            # readings. Only a clearly earlier end cuts them, one interval after it.
            base = now if end >= now - FUTURE_TOLERANCE else end
            run.cutoff = base + timedelta(seconds=self._interval_s)
            run.end = end
            run.state = "analysing"
            run.analysis_id = uuid.uuid4().hex[:12]
        run.stop.set()
        threading.Thread(
            target=self._analyse_run, args=(run,), name=f"loadtest-analysis-{run.run_id[:40]}",
            daemon=True,
        ).start()
        return run

    def shutdown(self) -> None:
        """Stop every sampler (the server is going away)."""
        with self._lock:
            runs = list(self._runs.values())
        for run in runs:
            run.stop.set()

    def _end_time(self, run: LoadTestRun, body: object) -> datetime:
        now = self._now()
        if body is None:
            end = run.context_end or now
        elif isinstance(body, dict):
            # Unknown properties are allowed (perfsage-spec loadtest-end/0); only "end" is read.
            raw = body.get("end")
            end = run.context_end or now if raw is None else _parse_rfc3339("end", raw)
        else:
            raise LoadTestError(422, 'End body must be empty or {"end": "<RFC 3339 timestamp>"}')
        if end <= run.start:
            raise LoadTestError(
                422, f"end {end.isoformat()} is not after the run start {run.start.isoformat()}"
            )
        if end > now + FUTURE_TOLERANCE:
            raise LoadTestError(422, f"end {end.isoformat()} is in the future (now is {now.isoformat()})")
        if end - run.start > MAX_WINDOW:
            raise LoadTestError(
                422, f"the run lasted {end - run.start}; the longest window that can be analysed is {MAX_WINDOW}"
            )
        return end

    def _evict_locked(self) -> None:
        finished = [rid for rid, r in self._runs.items() if r.state in ("done", "failed")]
        while len(self._runs) > self._max_kept and finished:
            self._runs.pop(finished.pop(0))

    def _sample_loop(self, run: LoadTestRun) -> None:
        try:
            sampler = self._sampler_factory(run.namespace, run.deployment)
        except Exception as exc:
            self._fail(run, f"sampling could not start: {exc}")
            return
        since_seconds = math.ceil(self._interval_s * 2) + 5
        deadline = run.start + MAX_WINDOW
        while True:
            try:
                read_at = self._now()
                run.accumulator.add(sampler.sample(since_seconds), read_at)
            except Exception as exc:
                run.accumulator.add_failure(f"sample failed: {exc}")
                logger.warning("Load-test run %s: sample failed: %s", run.run_id, exc)
            if self._now() >= deadline:
                # A run not ended within the longest analysable window fails and frees its slot.
                self._fail(
                    run,
                    f"the run was not ended within {MAX_WINDOW}; analyse the part you need with "
                    "signalpilot analyze --window",
                )
                return
            if run.stop.wait(self._interval_s):
                return

    def _fail(self, run: LoadTestRun, error: str) -> None:
        """Fail a running run: it stops sampling, drops its samples and frees its slot."""
        with self._lock:
            if run.state != "running":
                return
            run.state = "failed"
            run.error = error
            run.accumulator = SampleAccumulator(self._interval_s, 0)
            self._evict_locked()
        run.stop.set()
        logger.warning("Load-test run %s: %s", run.run_id, error)

    def _analyse_run(self, run: LoadTestRun) -> None:
        from signalpilot.analysis.options import AnalysisOptions

        try:
            if run.sampler_thread is not None:
                run.sampler_thread.join(timeout=max(60.0, self._interval_s * 3))
            assert run.end is not None
            options = AnalysisOptions(
                namespace=run.namespace,
                deployment=run.deployment,
                window=TimeWindow(run.start, run.end),
                run_id=run.run_id,
                analysis_id=run.analysis_id,
                samples=run.accumulator.evidence(cutoff=run.cutoff),
            )
            # Only the status is needed from now on; do not keep the samples of finished runs.
            run.accumulator = SampleAccumulator(self._interval_s, 0)
            self._analyse(options)
        except Exception as exc:
            message = str(exc).strip() or type(exc).__name__
            logger.warning("Load-test run %s: analysis failed: %s", run.run_id, message)
            with self._lock:
                run.state = "failed"
                run.error = message[:1000]
                self._evict_locked()
            return
        with self._lock:
            run.state = "done"
            self._evict_locked()


# SignalPilot 1.1: Window Analysis and JSON Contract — Design Spec

**Date:** 2026-12-22
**Status:** Approved for planning
**Roadmap:** PerfSage Ecosystem Roadmap 2027, section 5 ("SignalPilot 1.1 'Any window'")

## 1. Why

SignalPilot can only describe the cluster as it is *now*. Every Prometheus, cAdvisor and metrics-server query is an instant query stamped `datetime.now()`, and nothing has an end time. A load test, an alert or an incident is a *window* in the past, so none of the ecosystem features can be built on 1.0:

- Reveal's server panel needs "what did the server do between 14:00 and 14:30?"
- The JMeter MCP's `correlate_with_signalpilot` already calls SignalPilot with a window and fails on every call (wrong flags, Rich text on stdout, mismatched field names).
- The before/after-deploy regression detector gets an empty "before" set for metrics, so its z-score is always 0.

While designing this we also found that **the Prometheus collector has never returned data**: `PrometheusCollector.query()` reads `result` from the top level of the response (`collectors/prometheus.py:87-88`), but the Prometheus HTTP API nests it under `data.result`. Errors are also swallowed (`:89-90`), so the analysis never reports itself as degraded. No unit test exercises `query()`, and none of the files in `evidence/` contains a Prometheus-sourced signal.

## 2. Scope

SignalPilot 1.1 is split into separate specs. **This spec covers:**

1. Window analysis for `analyze` and `gate`: `--window`, `--baseline-window`, `--run-id`.
2. A versioned JSON contract on stdout: `--format json`.
3. Prometheus fixes: correct response parsing, explicit errors, range queries.
4. Releasing the work already on `main` since 1.0.0 (pipeline, web UI, sizing, krew packaging) as **1.1.0**.

**Separate specs (not here):** load-test capture mode (higher-resolution sampling during a run), record/replay fixtures for the 16 scenarios, window analysis in the web UI, the SignalPilot MCP server, and the JMeter MCP consumer fix (other repo).

**Non-goals:** `--all-deployments` with `--window` (rejected with an explicit error in 1.1), Loki/OTel collectors, new RCA rules, changes to deploy-anchored analysis when `--window` is not given (other than the Prometheus bug fix).

## 3. User-facing behaviour

```bash
# Load test that ran 14:00–14:30 UTC; baseline defaults to the 30 minutes before it
signalpilot analyze shop -d checkout --window 2026-12-22T14:00:00Z..2026-12-22T14:30:00Z --format json

# Relative times; explicit baseline; correlation id from the load-test run
signalpilot analyze shop --window now-30m..now --baseline-window now-90m..now-60m --run-id 01JG3K… -o report.html

# CI gate on the test window
signalpilot gate shop -d checkout --window 1797948000000..1797949800000 --format json --junit-xml sp.xml
```

### Time syntax

| Form | Example | Meaning |
|---|---|---|
| RFC 3339 with offset | `2026-12-22T14:00:00Z`, `2026-12-22T19:30:00+05:30` | Absolute; a missing offset is rejected |
| Epoch seconds or milliseconds | `1797948000`, `1797948000000` | Values ≥ 10¹² are milliseconds |
| `now` | `now` | Current time |
| Relative | `now-30m`, `now-2h`, `now-45s`, `now-1d` | Units `s m h d` |

### Validation (all raise `WindowError`, exit code 2, message names the flag and the raw value)

- The value contains `..` and both sides parse.
- `start < end`.
- `end ≤ now + 60 s`.
- `end − start ≤ 24 h`.
- `--baseline-window` ends at or before the analysis window starts.
- `--baseline-window` or `--run-id` without `--window` is rejected.
- `--window` with `--all-deployments` is rejected: "window analysis of all deployments is not supported in 1.1".

**Default baseline:** the same duration immediately before the window, `[start − duration, start)`.

### Output

- `--format text` (default): unchanged Rich console output.
- `--format json`: stdout contains **only** the JSON envelope below; all human output is suppressed. Errors go to stderr as plain text with exit code 1 (analysis failure) or 2 (usage error).
- `--json-out PATH` keeps writing the raw `Analysis` model as in 1.0 (unchanged, for compatibility). The envelope is the stable contract for integrations.

```json
{
  "schema": "perfsage.signalpilot.analysis/1.0",
  "signalpilot_version": "1.1.0",
  "analysis": {
    "id": "…", "namespace": "shop", "deployment": "checkout",
    "run_id": "01JG3K…",
    "window": {
      "start": "2026-12-22T14:00:00Z", "end": "2026-12-22T14:30:00Z",
      "baseline_start": "2026-12-22T13:30:00Z", "baseline_end": "2026-12-22T14:00:00Z",
      "step_s": 15
    },
    "source_coverage": [
      {"source": "prometheus", "status": "ok", "detail": "range query, step 15s"},
      {"source": "events", "status": "partial", "detail": "window starts 3h ago; Kubernetes keeps events for about 1h by default"},
      {"source": "kube_api", "status": "skipped", "detail": "current-state source; window ended 2h ago (tolerance 300s)"}
    ],
    "findings": [ … unchanged Finding schema … ],
    "regressions": [ … ], "degraded": false, "…": "all other Analysis fields"
  }
}
```

## 4. Design

### 4.1 Source behaviour in window mode

| Source | Kind | Window behaviour |
|---|---|---|
| Prometheus | historical | Range query over `[baseline_start, end]` at `step_s`. Every point becomes a timeline signal (for regression detection); RCA rules receive **one peak signal per series** inside the analysis window. |
| Events | historical | Keep events whose first-to-last occurrence overlaps `[baseline_start, end]`; an event still repeating through the window reaches the RCA rules, with the original times in its message and labels. Coverage is `partial` when `baseline_start` is more than 1 h ago. |
| Logs | historical | Read with `since_seconds = now − baseline_start` and `timestamps=True` (capped by `log_tail_lines`). Lines are split by timestamp into baseline and analysis text for drain3 clustering; lines after `end` are dropped. For restarted containers the previous (terminated) log is read too, so pre-restart stack traces are included. A container that simply has no logs (HTTP 400/404) makes coverage `partial` without degrading; the analysis is degraded only when every container read fails or on other API errors (401, 403, 5xx, transport). Coverage is `partial` when the tail cap was hit; only pods that still exist can be read. |
| kube_api, metrics-server, cAdvisor, network | current state | Used only when the window ended within `snapshot_tolerance_s` (default 300 s) of now; otherwise skipped with the reason in coverage. kube_api stamps pod creation time, not event time, so its signals cannot be filtered by window. |
| Deploy diff + git | context | Included only when the rollout time is inside `[baseline_start, end]`; otherwise coverage says "no rollout inside the window". |

**Minimum data rule.** A window analysis needs Prometheus or events to succeed. If the window is historical (current-state sources skipped) and Prometheus is unreachable, the analysis fails with `InsufficientDataError`: *"Analysing a window that ended N min ago needs Prometheus; none reachable (tried: …). Set SIGNALPILOT_PROMETHEUS_URL."*

**Prometheus availability.** When `SIGNALPILOT_PROMETHEUS_URL` (or the persisted setting) is set, only that URL is tried. If it is unreachable or answers non-200, the analysis records a collection error naming the URL and reason and is marked degraded (`gate` fails); in window mode the coverage status is `failed`. When no URL is set and auto-discovery finds nothing, coverage is `skipped` and the analysis is not degraded. A historical window still fails with `InsufficientDataError`, listing the URLs tried.

**Latency rule.** `latency_spike` fires only on a worsening p95 regression, a p95 above `latency_p95_threshold_s` (default 1.0 s), or a new slow-request log pattern. Regressions are direction-aware: every tracked metric is higher-is-worse, so an improvement is never a regression (also applies to deploy-anchored analysis).

**Regression detection.** Before = timeline signals in `[baseline_start, baseline_end)`, after = `[start, end]`, using the existing IQR + z-score detector with no target-name filter (pod scoping already happens in the queries).

**Prometheus range step.** `step_s = max(15, ceil((end − baseline_start) / 600))`, so each series has at most about 600 points. The `rate()` range is `max(4 × step_s, 60)` seconds so short tests are not smoothed away.

**Low values.** Range queries keep every sample, including zeros (severity still follows the thresholds); instant mode keeps skipping values below 1 %. The error ratio uses `(errors or 0 * total) / total` so a pod that has never returned a 5xx has a zero baseline. Error-rate and latency queries are scoped with `pod=~"<deployment>-.*"` like the CPU and memory queries; latency is `histogram_quantile(q, sum by (le, pod) (rate(…)))`.

**Flat baselines.** When the baseline standard deviation is zero the z-score is undefined, so a regression is an increase above a per-metric minimum (`regression_min_delta`: error rate 0.01, throttle 0.05, latency 0.05 s, …). The increase must also reach `regression_min_pct_change`, unless the baseline is exactly zero. `pct_change` is relative to `max(|before|, minimum)`. IQR filtering is skipped when the IQR is zero.

**Wording and new log patterns.** Without a rollout, findings and the narrative speak of the analysis window and offer no rollback. If baseline logs are empty, no log pattern is marked new. Completeness is judged per container: a container's baseline is complete if it returned fewer lines than the tail limit or its earliest timestamped line is at or before `baseline.start`; patterns seen only in containers with incomplete baselines are not marked new. Coverage says which applies. Rollback fixes (including for image pull errors) are offered only when a rollout was found.

### 4.2 Prometheus fixes (also apply outside window mode)

- Parse `payload["data"]["result"]`; require `payload["status"] == "success"`.
- Use the sample timestamp Prometheus returns for each point, and drop `NaN`/`Inf` values (division by zero in `rate()` ratios and `histogram_quantile` with no traffic).
- CPU throttle ratio becomes `rate(container_cpu_cfs_throttled_periods_total) / rate(container_cpu_cfs_periods_total)`. 1.0 divided throttled *seconds* by *periods*, which is not a ratio.
- HTTP error rate becomes `sum by (pod) (rate(…{status=~"5.."}[r])) / sum by (pod) (rate(…[r]))`. In 1.0 the two sides had different label sets (`status`), so Prometheus' one-to-one matching returned nothing.
- Raise `PrometheusQueryError` (a `RuntimeError`) on transport errors, non-200 status or `status: "error"`. The message includes the URL, the PromQL and the HTTP status or error type. The registry already turns a collector exception into `collection_errors` + `degraded=True`.
- **Behaviour change (documented in CHANGELOG):** a Prometheus outage now marks the analysis degraded, and `gate` fails on degraded analyses, as it already does for other collectors.

The HTML report autoescapes every value (the template's `.j2` suffix previously left escaping off). The dashboard serves a saved report by re-rendering its stored analysis JSON; if that JSON cannot be loaded it returns an explicit HTTP 500 and never the saved HTML. Dashboard JavaScript inserts server- and cluster-derived values as text nodes only.

### 4.3 Code changes

| File | Change |
|---|---|
| `analysis/window.py` (new) | `TimeWindow`, `WindowError`, `parse_time`, `parse_window`, `default_baseline`, `validate_baseline`, `choose_step`, `rate_range_s`, `peak_per_series` |
| `models.py` | `AnalysisWindow`, `SourceCoverage`; `Analysis.window`, `Analysis.run_id`, `Analysis.source_coverage` (all optional / default empty, so stored 1.0 analyses still load) |
| `collectors/prometheus.py` | `PrometheusQueryError`, `_get`, `query`, `query_range`; `collect(..., since_ts, until_ts)` switches to range mode when both are given |
| `collectors/base.py`, all collectors, `registry.py` | `collect(..., until_ts=None)`; events filters by it; registry passes `until_ts` and accepts `exclude` (collector names to skip) |
| `collectors/logs.py` | `collect_window(namespace, deployment, pod_selector, baseline, window) -> WindowLogs` |
| `analysis/window_collect.py` (new) | `collect_for_window(...) -> WindowCollection`: chooses sources, runs them, splits the timeline, reduces Prometheus to peaks, builds coverage and enforces the minimum data rule |
| `analysis/options.py` | `window`, `baseline`, `run_id` |
| `analysis/pipeline.py` | Calls `collect_for_window` when `options.window` is set; stores window, run id and coverage on `Analysis` |
| `report/json_envelope.py` (new) | `to_envelope(analysis) -> dict` |
| `cli.py` | Flags on `analyze` and `gate`; `--format json` |
| `report/templates/report.html.j2` | Window banner and coverage table when `analysis.window` is set |
| `config.py` | `snapshot_tolerance_s: int = 300` |
| Docs | README section, `docs/JSON_OUTPUT.md`, CHANGELOG 1.1.0, version 1.1.0 |

**Strict JSON.** The envelope is written with `allow_nan=False`; a NaN or infinite number fails with exit 1 and a stderr message naming its JSON path. Time values outside the supported range are usage errors (exit 2).

**Metrics without a `pod` label.** If a deployment-scoped error-rate or latency query is empty, one instant `count(metric{namespace,pod=""})` per metric (at the window end) checks for unlabelled series. If there are any, or the check itself fails, Prometheus coverage is `partial` with a note; the analysis is never degraded or failed by this check. Partial and failed coverage is shown on the console and in the HTML report with or without a window. A failed previous-log read makes that container's baseline incomplete.

**Credentials.** `user:password@` in the Prometheus URL is sent as basic auth and removed from every URL shown in errors, logs, JSON, HTML, `config show` and the settings API.

An `@` outside the host (usually an unencoded `/`, `?` or `#` in a password) redacts the whole URL, unless the host is a valid `host[:port]`, a `/` path follows and the `@` is only in the query. Such URLs are not requested and cannot be saved with `config set` or the dashboard (environment variables are not validated; they are only redacted). "Clear stored Prometheus credentials" keeps newly typed credentials.

### 4.4 Known limitations (not addressed in 1.1)

- A `--baseline-window` far from the window makes one range query span both, so the step is derived from the whole span and the window is sampled more coarsely. Two separate range queries would be better.
- `LOG_ERROR_RATE` is not compared baseline-vs-window by the regression detector in window mode (log signals exist only for the window).
- `pod=~"<deployment>-.*"` also matches workloads whose names start with `<deployment>-`.

## 5. Testing

- Unit tests for every new function and for each collector change, using mocks in the existing style (`unittest.mock`, `SimpleNamespace` fixtures, `freezegun`). The Prometheus tests use real-shaped API payloads (`{"status":"success","data":{"resultType":"matrix","result":[…]}}`) so the parsing bug cannot come back.
- CLI tests with `typer.testing.CliRunner`: flag validation exit codes and that `--format json` stdout parses as JSON with the schema id.
- The full unit suite stays green (`pytest tests/unit`), plus `ruff check src tests`.
- Manual check on the local K3s cluster when available: run `signalpilot analyze signalpilot-test --window now-15m..now --format json` against a sample scenario and confirm Prometheus coverage is `ok` with non-empty regressions.

## 6. Release

Version 1.1.0 in `pyproject.toml` and `src/signalpilot/__init__.py`; CHANGELOG lists the July work (shared pipeline, persistent web UI, `size`, krew/PyInstaller), window analysis, the JSON contract and the Prometheus fix with its behaviour change. Pushing the `v1.1.0` tag publishes to PyPI and must be confirmed by the owner first.

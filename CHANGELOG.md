# Changelog

All notable changes to PerfSage SignalPilot are documented here.

## [1.2.0] - Unreleased

### Added

- **`signalpilot mcp`**, a read-only MCP server on stdio (install the `mcp` extra) with the tools `issues`, `investigate` (a window or one issue), `get_evidence`, `get_changes`, `timeline` and `compare_windows`. Output is bounded JSON with secrets redacted, control characters removed and cluster text marked as untrusted data. `--replay DIR` answers from recordings.
- **Load-test mode** (perfsage-spec protocols, section 3): `POST /api/loadtest/runs` with a Run Context v1, `POST /api/loadtest/runs/{run_id}/end` and `GET /api/loadtest/runs/{run_id}`. While a run is active the namespace is sampled every `loadtest_sample_interval_s` (10 s), and the analysis of the run keeps the peaks, pod states, events and logs of pods replaced during the test.
- **Record and replay.** `analyze --record FILE.json[.gz]` saves the collector output; `signalpilot replay FILE` analyses it again offline.
- Golden recordings of every scenario in `deploy/samples`, recorded on k3s, with a test that replay gives the same rule, target and severity as the live analysis (and the same confidence within 0.05).
- `signalpilot ui`, the name used by the PerfSage protocols, as an alias of `serve`.

### Security

- The web server answers only to the host names in `web_allowed_hosts` (`127.0.0.1`, `localhost`, `::1` by default; add more with `--allow-host`), which stops DNS rebinding, and refuses requests started by another site (`Origin` or `Sec-Fetch-Site`); a link from elsewhere may still open the dashboard or a report in a tab. Pages send `X-Frame-Options: DENY` and `frame-ancestors 'none'`. Earlier versions had neither check. If you reach the dashboard through another name, start it with `--allow-host <name>`.

### Changed

- Log redaction also covers quoted JSON keys (`"password": "…"`), `passwd`, `pwd`, `api-key` / `x-api-key` and `access_key`.
- Reading settings no longer creates `.signalpilot/` when nothing has been saved, so `replay` and `signalpilot mcp` work from a read-only directory.
- The analysis pipeline is split into collection and analysis, so live analysis, replay, the MCP server and load-test mode share the same steps.

[1.2.0]: https://github.com/perfsage/signalpilot/releases/tag/v1.2.0

## [1.1.0] - 2026-12-22

### Added

- **Window analysis.** `signalpilot analyze` and `signalpilot gate` accept `--window START..END`, `--baseline-window` and `--run-id`. Analyse a load test, an alert or an incident instead of only the latest deploy. Each analysis reports which sources could see the window (`source_coverage`).
- **`--format json`.** A versioned envelope (`perfsage.signalpilot.analysis/1.0`) on stdout for CI and integrations; see `docs/JSON_OUTPUT.md`.
- Shared analysis pipeline for the CLI and the web dashboard, with SQLite-backed persistent reports, settings and live progress.
- `signalpilot size` sizing recommendations, and batch analysis of every deployment in a namespace (`--all-deployments`).
- Standalone `kubectl-signalpilot` binaries and a krew manifest.

### Fixed

- **Prometheus signals were never collected.** The collector read `result` from the wrong level of the API response, so p95/p99 latency, error rate, CPU throttling and memory from Prometheus were always empty.
- CPU throttle ratio now divides throttled CFS periods by all periods (1.0 divided throttled seconds by periods).
- HTTP error rate is aggregated per pod, so the 5xx / total division returns data.
- Findings name the affected pod. Every `Pending` pod used to count as unschedulable and every not-ready pod as a probe failure, so those findings could point at a pod that was crash looping or pulling its image. CPU throttling now reports the most throttled pod, a latency finding names the slow workload, and a plain back-off event is no longer reported as an init container failure.
- Suggested `kubectl` commands include the namespace and the real workload, pod and container names.
  A deployment name is taken from a pod name only when it has the ReplicaSet form; other pods get a placeholder.
- Containers that cannot start are reported with the reason (`CreateContainerConfigError`, `RunContainerError`, `InvalidImageName`, a failing or unpullable init container, or still creating 5 minutes after the pod last moved on), and failed pods with their exit code. Native sidecars stopped with their pod, or running again after a restart, are not init failures. A failed pod is left out once another pod of the same owner is ready or succeeded, or when it failed before the analysed period (one hour without a window).
- Not-ready Service endpoints are reported as such, not as a failing pod probe, and only when no container problem explains them.
- A missing ConfigMap or Secret is reported only from a Warning event that says so, not from any mention of the words, and not for other failed mounts. Image-pull findings name every affected pod, and evidence comes from the pod in the finding.
- Window analysis reports errors that have no baseline to compare against (usual after a rollout, when the old pods are gone) instead of "No significant issues". They are not called new or a regression. They are HIGH only after a rollout and when at least 5% of log lines are errors (stack traces aside); lines below error level are not counted.
- A rollback or re-deploy of an earlier template is now seen as a rollout: it is dated by the pods, not by the reused ReplicaSet.
- metrics-server CPU readings in microcores (`465u`) no longer fail the whole source.
- Unreadable container logs are reported as one line each, without API headers and raw response bodies.
- Sample scenarios: the regression v1 deployment and the load generator run, and the latency app exports a correct histogram.

### Security

- The HTML report (also served by the dashboard) now escapes all values. In 1.0, resource names, log templates, event messages and explanations were inserted as raw HTML. The dashboard now re-renders a saved report from its stored analysis instead of serving the saved HTML, so reports saved by earlier versions are escaped too (the "generated" time shown is the render time). HTML files already on disk are not rewritten.
- Dashboard scripts build the page with text nodes, so error messages, warnings and resource names are never parsed as HTML.

### Changed

- In window analysis without a rollout, findings and the narrative refer to the analysis window, and no rollback is suggested. Log patterns are not marked new when the baseline logs are empty, or when they appear only in containers whose baseline was cut off by the tail limit. Image pull errors suggest a rollback only when a rollout was found.
- A flat non-zero baseline also needs `regression_min_pct_change` before an increase counts as a regression.
- Application metrics without a `pod` label, which cannot be scoped to `--deployment`, are reported as a coverage note.
- Credentials in the Prometheus URL are sent as basic auth and no longer appear in errors, logs, reports, `config show` or the settings API. The dashboard settings can clear stored credentials. A URL whose credentials cannot be told apart (an `@` outside the host) is redacted entirely and cannot be saved; percent-encode special characters in the password.\n- Partial and failed source coverage is printed on the console and shown in the HTML report, with or without `--window`.\n- The check for application metrics without a `pod` label can no longer fail the Prometheus collection.
- A container with no logs to give (waiting to start, image pull failure) no longer marks the analysis as degraded.
- Range queries keep zero samples, and a flat baseline now counts as a regression when the increase exceeds a per-metric minimum (`regression_min_delta`), so a rise from no errors is reported.
- Error-rate and latency queries are scoped to `--deployment`.
- Events that started before or continue after the window are kept when they overlap it.
- Restarted containers' previous logs are included in window analysis.
- `--format json` never emits NaN or Infinity: it exits 1 and names the offending field. Out-of-range `--window` values are usage errors (exit 2).
- Error messages and finding text are printed literally on the console instead of being read as Rich markup.
- A configured Prometheus URL is never silently replaced by auto-discovered addresses. If it is unreachable, the analysis is degraded and says why.
- `latency_spike` no longer fires just because latency data exists; it needs a worse p95, a p95 above `latency_p95_threshold_s` or new slow-request log patterns. Improvements are no longer reported as regressions.
- A Prometheus query failure now raises a clear error and marks the analysis as degraded instead of being ignored. `signalpilot gate` fails on degraded analyses, as it already did for other sources.

[1.1.0]: https://github.com/perfsage/signalpilot/releases/tag/v1.1.0

## [1.0.0] - 2026-06-17

### Added

- **Launch release** — open-source Kubernetes post-deploy RCA copilot
- `signalpilot analyze` — HTML/CLI report with ranked findings and copy-paste `kubectl` fixes
- `signalpilot gate` — CI gate with JUnit XML export (exit non-zero on HIGH+ findings)
- `signalpilot serve` — web dashboard for interactive RCA
- `signalpilot watch` — auto-analyze on deploy events
- Observe → correlate → explain → recommend → verify → learn loop
- 8 deterministic RCA rules: `oom_killed`, `cpu_throttled`, `crash_loop`, `image_pull_error`, `probe_failure`, `pending_unschedulable`, `code_regression`, `network_latency`
- Parallel collectors: K8s API, events, metrics-server, logs, cAdvisor, network, Prometheus (auto-detect), git (optional)
- Read-only RBAC manifest at `deploy/signalpilot-rbac.yaml` — no agents in app pods
- Optional LLM narrative polish (OpenAI/Anthropic) — core RCA runs without any API key
- 16 deploy sample scenarios under `deploy/samples/` for local testing
- Sample HTML report at `examples/sample-report.html`

### Install

```bash
pip install perfsage-signalpilot
```

PyPI package: [`perfsage-signalpilot`](https://pypi.org/project/perfsage-signalpilot/) · CLI command: `signalpilot`

[1.0.0]: https://github.com/perfsage/signalpilot/releases/tag/v1.0.0

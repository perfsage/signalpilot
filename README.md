<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="PerfSage SignalPilot — Kubernetes RCA that answers why errors spiked after your last deploy">
</p>

<p align="center">
  <a href="https://pypi.org/project/perfsage-signalpilot/"><img src="https://img.shields.io/pypi/v/perfsage-signalpilot.svg" alt="PyPI"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.12+-0D1F3C.svg" alt="Python 3.12+"></a>
  <a href="https://kubernetes.io/"><img src="https://img.shields.io/badge/k8s-1.22+-38BDF8.svg" alt="Kubernetes 1.22+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F4F1ED.svg?labelColor=0D1F3C" alt="MIT License"></a>
</p>

<p align="center">
  <b>Stop tab-switching. Start fixing.</b><br>
  Open-source Kubernetes RCA that correlates deploy diffs, events, metrics, logs, and git — then hands you ranked findings with copy-paste <code>kubectl</code> fixes.
</p>

<p align="center">
  <a href="#install-in-60-seconds"><strong>Install in 60 seconds →</strong></a>
  &nbsp;·&nbsp;
  <a href="examples/sample-report.html"><strong>Sample report</strong></a>
  &nbsp;·&nbsp;
  <a href="https://perfsage.com/signalpilot/"><strong>Landing page</strong></a>
</p>

---

## The 2 AM problem

Your deploy is green. Slack is not.

Grafana shows a spike. `kubectl describe` shows symptoms. Logs show noise. The war room burns an hour correlating what changed — image tag? memory limit? a bad commit? — while customers wait.

**SignalPilot was built for that moment.**

One command. One HTML report. Ranked root causes with evidence from every signal source that matters — and the exact `kubectl` to run next.

---

<p align="center">
  <img src="./assets/readme/section-proof.svg" width="100%" alt="Proof — open a real SignalPilot RCA report">
</p>

**[Open the sample RCA report →](examples/sample-report.html)**  
See a real CRITICAL finding (`ImagePullBackOff`), confidence score, multi-source evidence, and copy-paste rollback commands.

---

## Why teams switch

| | `kubectl` + dashboards | SignalPilot |
|---|---|---|
| **Deploy context** | You dig for the diff | Diff fused into every finding |
| **Evidence** | Manual tab-switching | Events + metrics + logs + git in one report |
| **Output** | Raw YAML and charts | Ranked findings + copy-paste fixes |
| **Time to RCA** | Hours in a typical war room | Under 5 minutes for typical regressions |
| **Agents in the cluster** | Often required by APM tools | Read-only RBAC only — no app pod agents |
| **Price** | Free tools, paid platforms | **MIT open source** |

Not another dashboard. **Analysis you can act on.**  
Core RCA is deterministic rules. Optional LLM polish only if you want it.

---

<p align="center">
  <img src="./assets/readme/workflow.svg" width="100%" alt="SignalPilot loop: Observe, Correlate, Recommend, Verify">
</p>

1. **Observe** — parallel collectors across K8s API, metrics-server, logs, cAdvisor, Prometheus, network, and optional git  
2. **Correlate** — rules fuse proof (e.g. OOMKilled + memory at 94% of limit + commit touching heap code → undersized memory)  
3. **Recommend** — ranked, copy-paste `kubectl` fixes  
4. **Verify** — baseline before the fix, compare after the next deploy: Fixed / Regressed / Unchanged  

---

## Install in 60 seconds

```bash
pip install perfsage-signalpilot
kubectl apply -f deploy/signalpilot-rbac.yaml
signalpilot analyze my-namespace --deployment my-app --output report.html
```

Open `report.html`. That is your first RCA.

<details>
<summary><strong>PyPI wheel unavailable?</strong> Install from the v1.0.0 GitHub release</summary>

```bash
pip install https://github.com/perfsage/signalpilot/releases/download/v1.0.0/perfsage_signalpilot-1.0.0-py3-none-any.whl
```

</details>

<details>
<summary><strong>Prefer a kubectl plugin?</strong> krew + standalone binaries</summary>

```bash
kubectl krew install --manifest=packaging/krew/signalpilot.yaml --archive=<downloaded-archive>
# once published to the krew-index:
kubectl krew install signalpilot
kubectl signalpilot analyze <namespace>
```

Standalone `kubectl-signalpilot` binaries (no Python required) ship for macOS / Linux / Windows on every tagged release — see [`packaging/README.md`](packaging/README.md).

</details>

<details>
<summary><strong>Install from source</strong></summary>

```bash
git clone https://github.com/perfsage/signalpilot
cd signalpilot && pip install -e .
```

</details>

### Ship it in CI

Fail the pipeline when HIGH+ findings appear:

```bash
signalpilot gate my-namespace --deployment my-app --junit-xml results.xml
```

### Analyse a load-test window

Point SignalPilot at the minutes your load test ran. It compares them with the same length of time just before, and tells you which sources could see that window:

```bash
signalpilot analyze shop -d checkout --window 2026-12-22T14:00:00Z..2026-12-22T14:30:00Z
signalpilot analyze shop --window now-30m..now --format json        # machine-readable, for CI and tools
signalpilot gate shop -d checkout --window now-30m..now --junit-xml sp.xml
```

With `--deployment`, Prometheus queries select pods by the `pod` label (`pod=~"<deployment>-.*"`). Application metrics (`http_requests_total` or `requests_total`, and the request-duration histograms) need that label; without it they cannot be scoped to one deployment, so they are left out and the report says so.

Prometheus basic auth can be put in the URL (`http://user:password@host:9090`); it is never shown back. Percent-encode special characters in the password (`/` as `%2F`, `?` as `%3F`, `#` as `%23`). To change or remove stored credentials, tick "Clear stored Prometheus credentials" in the dashboard settings, or replace the whole URL with `signalpilot config set prometheus-url http://host:9090`.

Times can be RFC 3339 with an offset, epoch seconds or milliseconds, `now`, or `now-30m`. Windows that ended more than 5 minutes ago need Prometheus. The JSON contract is documented in [`docs/JSON_OUTPUT.md`](docs/JSON_OUTPUT.md).

### Let the load test tell SignalPilot when it runs

Start the server (`signalpilot ui`, the same as `signalpilot serve`) and have your load-test tool announce the run with a PerfSage Run Context v1 document. While the run is active SignalPilot samples the namespace every 10 seconds, so restarts, OOM kills, events and logs of pods that are replaced during the test are still in the analysis at the end.

```bash
signalpilot ui &                                              # http://127.0.0.1:8080

curl -X POST localhost:8080/api/loadtest/runs -H 'Content-Type: application/json' -d '{
  "schema": "perfsage.run-context/1.0", "run_id": "checkout-500u-42", "project": "checkout",
  "sut": {"k8s": {"namespace": "shop", "workloads": ["checkout"]}}}'
# -> 201 {"run_id": "checkout-500u-42"}

curl -X POST localhost:8080/api/loadtest/runs/checkout-500u-42/end     # or -d '{"end": "<RFC 3339>"}'
# -> 202 {"run_id": "checkout-500u-42", "analysis_id": "…"}

curl localhost:8080/api/loadtest/runs/checkout-500u-42
# -> {"run_id": …, "state": "running|analysing|done|failed", "analysis_id": …, "error": …}
```

The analysis is saved like any other (`/api/analyses/<analysis_id>`, `/analyze/result/<analysis_id>`); its `loadtest` coverage line says how many samples were taken and how many pods were seen only while sampling. A run that is not ended within 24 hours, or whose sampling cannot start (for example no cluster access), fails with the reason and stops sampling. With an explicit earlier end, only readings taken up to that end are used. One workload in `sut.k8s.workloads` analyses that deployment; none or several analyse the whole namespace.

The server answers only to `127.0.0.1`, `localhost` and `::1`, and refuses requests that another web site starts from a browser (a link from elsewhere may still open the dashboard or a report). To reach it from another machine, bind it and name the host it is reached by: `signalpilot ui --host 0.0.0.0 --allow-host perf-lab.internal`.

### Ask from your agent (MCP)

`signalpilot mcp` is a read-only [MCP](https://modelcontextprotocol.io) server on stdio for Claude, Cursor and other agents.

```bash
pip install 'perfsage-signalpilot[mcp]'
```

```json
{ "mcpServers": { "signalpilot": { "command": "signalpilot", "args": ["mcp"] } } }
```

| Tool | Answers |
|------|---------|
| `issues` | Ranked issues in a namespace (or one deployment) for a window, default the last hour |
| `investigate` | A window (`namespace`, `window`, `baseline_window`) or one issue (`analysis_id`, `issue_id`): narrative, explanations, fixes, regressions, new log patterns, the rollout |
| `get_evidence` | Every evidence item behind an issue |
| `get_changes` | Deployment rollouts with images before and after, default the last 24 hours |
| `timeline` | Rollouts, restarts, OOM kills, events and log error bursts in order, plus metric peaks |
| `compare_windows` | Window B against window A: regressions, issues new, resolved and in both |

Every tool only reads the cluster, and nothing is written to the history. Output is JSON, at most 60,000 characters, with secrets redacted and terminal control characters removed. Text that comes from the cluster is marked as data, so an agent should not follow instructions found in a log line. Issues of saved analyses (CLI, dashboard, load-test mode) can be followed up by their `analysis_id`. `signalpilot mcp --replay DIR` answers from recordings instead of a cluster.

### Record and replay

`--record` saves what the collectors returned (signals, redacted logs, the rollout, topology, coverage), and `signalpilot replay` analyses it again without a cluster:

```bash
signalpilot analyze shop -d checkout --window now-30m..now --record incident.json.gz
signalpilot replay incident.json.gz                     # same findings, offline; --format json, -o report.html
```

Recordings are readable by their owner only. `tests/fixtures/recordings` has one for every scenario in `deploy/samples`, recorded on k3s, and the test suite checks that each replays to the findings of the live analysis.

### More commands you’ll actually use

```bash
# Git correlation — pin the suspect commit
signalpilot analyze my-namespace --deployment my-app --git-repo https://github.com/org/app

# Local web dashboard and load-test mode API
signalpilot ui

# Auto-analyze on every deploy
signalpilot watch my-namespace --output-dir ./reports/
```

---

## What it catches

| Rule | When it fires | Typical fix |
|------|---------------|-------------|
| `oom_killed` | OOMKilled + mem near limit | Raise memory limit |
| `cpu_throttled` | CFS throttle > 30% ± latency | Raise CPU limit/request |
| `crash_loop` | CrashLoopBackOff + logs + config diff | Fix env / rollback |
| `image_pull_error` | ImagePullBackOff / ErrImagePull | Fix tag / rollback |
| `probe_failure` | Readiness / liveness failing | Fix path, port, timing |
| `pending_unschedulable` | Pending + FailedScheduling | Reduce requests / add capacity |
| `code_regression` | New log fingerprints ± git suspect | Rollback / investigate commit |
| `network_latency` | TCP retransmits + DNS failures | Network policy / CoreDNS |

<details>
<summary><strong>Signal sources (tiered)</strong></summary>

| Tier | Source | Always-on? |
|------|--------|-----------|
| 0 | Deploy diff (image / env / resources / probes) | Yes |
| 0 | Git repo correlation | Optional (`--git-repo`) |
| 1 | K8s API: restarts, OOMKilled, CrashLoop, probes | Yes |
| 1 | K8s Events | Yes |
| 1 | metrics-server CPU / memory vs limits | Yes |
| 1 | Container logs (drain3 clustering, new errors) | Yes |
| 2 | cAdvisor: throttling, working-set | Yes |
| 2 | Network: endpoints, DNS | Yes |
| 4 | Prometheus p95/p99, error rate | Auto-detect |
| 4 | Loki, OTel / Jaeger | Auto-detect |

</details>

---

## Prerequisites

- Python 3.12+
- `kubectl` with cluster access
- Read-only RBAC: `kubectl apply -f deploy/signalpilot-rbac.yaml`
- Optional: Prometheus (auto-detected at common cluster URLs)

## Configuration

Env vars (`SIGNALPILOT_*`) or a `.env` file:

```bash
SIGNALPILOT_PROMETHEUS_URL=http://prometheus:9090
SIGNALPILOT_LLM_PROVIDER=openai                    # optional
SIGNALPILOT_LLM_API_KEY=sk-...                     # optional
SIGNALPILOT_SLACK_WEBHOOK_URL=https://hooks.slack.com/...
SIGNALPILOT_GATE_SEVERITY_THRESHOLD=high
SIGNALPILOT_BASELINE_WINDOW_S=1800
SIGNALPILOT_DATA_DIR=.signalpilot
SIGNALPILOT_WEB_ALLOWED_HOSTS='["127.0.0.1","localhost","::1"]'   # host names the server answers to
SIGNALPILOT_LOADTEST_SAMPLE_INTERVAL_S=10                         # sampling during a load-test run
```

---

## Part of the PerfSage ladder

1. **[PerfSage Reveal](https://perfsage.com/reveal/)** — JMeter JTL analysis in the lab  
2. **[SLO Reporter](https://perfsage.com/slo-plugin/)** — CI gates on load tests  
3. **SignalPilot** — post-deploy RCA in production ← you are here  

---

## Development

```bash
bash install.sh --dev
source .venv/bin/activate
pytest tests/unit/
pytest tests/e2e/                # requires kubectl + sample apps
bash scripts/reset_scenarios.sh  # deploy 16 test scenarios
```

---

## Ready when the next deploy misbehaves

```bash
pip install perfsage-signalpilot
signalpilot analyze my-namespace --deployment my-app --output report.html
```

**[Sample report](examples/sample-report.html)** · **[perfsage.com/signalpilot](https://perfsage.com/signalpilot/)** · **[Issues](https://github.com/perfsage/signalpilot/issues)**

---

## License

MIT © [PerfSage](https://perfsage.com)

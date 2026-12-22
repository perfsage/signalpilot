# JSON output (`--format json`)

`signalpilot analyze … --format json` and `signalpilot gate … --format json` print exactly one JSON document on stdout. Everything meant for humans (progress, the gate summary, errors) goes to stderr.

| Exit code | Meaning |
|---|---|
| 0 | Analysis completed (and, for `gate`, the gate passed) |
| 1 | Analysis failed, the gate failed, or the result held a NaN/infinite number; reason on stderr |
| 2 | Invalid flags (for example an unparseable `--window`) |

## Envelope

```json
{
  "schema": "perfsage.signalpilot.analysis/1.0",
  "signalpilot_version": "1.1.0",
  "analysis": { "…": "the Analysis model" }
}
```

`schema` changes only when a field is removed or changes meaning. New fields can appear in any 1.x release; ignore fields you don't know.

## Fields integrations use

| Path | Type | Notes |
|---|---|---|
| `analysis.findings[]` | list | `id`, `title`, `severity` (`critical/high/medium/low/info`), `confidence` 0–1, `target` {`kind`, `namespace`, `name`, `container`}, `evidence[]`, `explanation`, `fixes[]` {`description`, `kind`, `kubectl_snippet`, …}, `rule_id` |
| `analysis.regressions[]` | list | `metric`, `before_mean`, `after_mean`, `pct_change`, `z_score`, `is_regression` (baseline vs window) |
| `analysis.window` | object or null | `start`, `end`, `baseline_start`, `baseline_end` (RFC 3339 UTC), `step_s` |
| `analysis.run_id` | string or null | Value of `--run-id` |
| `analysis.source_coverage[]` | list | `source`, `status` (`ok/partial/skipped/failed`), `detail` |
| `analysis.degraded` | bool | A source failed; `gate` fails on degraded analyses |
| `analysis.collection_errors[]` | list | Human-readable reasons |

## Example

```bash
signalpilot analyze shop -d checkout \
  --window 2026-12-22T14:00:00Z..2026-12-22T14:30:00Z \
  --run-id 01JG3K7 --format json > signalpilot.json
```

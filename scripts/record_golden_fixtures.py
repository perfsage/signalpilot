"""Record the golden replay fixtures from a cluster running deploy/samples.

Usage (cluster with every sample applied in signalpilot-test, 07-regression-v2 and
10-load-generator applied a few minutes before):

    KUBECONFIG=... SIGNALPILOT_PROMETHEUS_URL=http://127.0.0.1:29090 \\
        .venv/bin/python scripts/record_golden_fixtures.py

Each scenario is analysed live with ``analyze --record --json-out``; the live findings become
the expected result that ``tests/unit/test_golden_replay.py`` checks replay against.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "tests" / "fixtures" / "recordings"
NAMESPACE = "signalpilot-test"

# (recording name, deployment, extra analyze arguments, sample manifests it covers)
SCENARIOS: list[tuple[str, str, list[str], list[str]]] = [
    ("01-oom", "sp-test-oom", [], ["01-oom.yaml"]),
    ("02-cpu-throttle", "sp-test-cpu", [], ["02-cpu-throttle.yaml"]),
    ("03-crashloop", "sp-test-crash", [], ["03-crashloop.yaml"]),
    ("04-imagepull", "sp-test-imagepull", [], ["04-imagepull.yaml"]),
    ("05-probe-fail", "sp-test-probe", [], ["05-probe-fail.yaml"]),
    ("06-unschedulable", "sp-test-unschedulable", [], ["06-unschedulable.yaml"]),
    ("07-regression", "sp-test-regression", [], ["07-regression-v1.yaml", "07-regression-v2.yaml"]),
    ("08-slow-transaction", "sp-test-slow", [], ["08-slow-transaction.yaml"]),
    ("09-dns-failure", "sp-test-dns", [], ["09-dns-failure.yaml"]),
    # The load generator drives sp-test-regression; record the load window, as a load test would.
    ("10-load-window", "sp-test-regression", ["--window", "now-10m..now", "--run-id", "golden-load"],
     ["10-load-generator.yaml"]),
    ("11-memory-leak", "sp-test-memory-leak", [], ["11-memory-leak.yaml"]),
    ("12-cascading-failure", "sp-test-cascading", [], ["12-cascading-failure.yaml"]),
    ("13-configmap-missing", "sp-test-configmap-missing", [], ["13-configmap-missing.yaml"]),
    ("14-init-container-fail", "sp-test-init-fail", [], ["14-init-container-fail.yaml"]),
    ("15-latency-prometheus", "sp-test-latency", [], ["15-latency-prometheus.yaml"]),
    # Without --git-repo: commit authors (e-mail addresses) stay out of the fixtures.
    ("16-git-correlation-demo", "sp-test-git-demo", [], ["16-git-correlation-demo.yaml"]),
]


def record(name: str, deployment: str, extra: list[str], workdir: Path) -> list[dict[str, object]]:
    recording = OUT / f"{name}.json.gz"
    dump = workdir / f"{name}.json"
    command = [
        sys.executable, "-m", "signalpilot", "analyze", NAMESPACE, "--deployment", deployment, "--quiet",
        "--record", str(recording), "--json-out", str(dump), *extra,
    ]
    result = subprocess.run(command, cwd=workdir, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(
            f"analyze for {name} ({deployment}) exited {result.returncode}:\n{result.stdout}\n{result.stderr}"
        )
    analysis = json.loads(dump.read_text())
    return [
        {
            "rule_id": f["rule_id"],
            "target_kind": f["target"]["kind"],
            "target_name": f["target"]["name"],
            "severity": f["severity"],
            "confidence": f["confidence"],
        }
        for f in analysis["findings"]
    ]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    expected: dict[str, object] = {"namespace": NAMESPACE, "scenarios": {}, "findings": {}}
    with tempfile.TemporaryDirectory(prefix="sp-golden-") as tmp:
        workdir = Path(tmp)
        for name, deployment, extra, manifests in SCENARIOS:
            findings = record(name, deployment, extra, workdir)
            for manifest in manifests:
                expected["scenarios"][manifest] = f"{name}.json.gz"  # type: ignore[index]
            expected["findings"][f"{name}.json.gz"] = findings  # type: ignore[index]
            print(f"{name}: {len(findings)} finding(s): {sorted({f['rule_id'] for f in findings})}")
    (OUT.parent / "recordings.expected.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

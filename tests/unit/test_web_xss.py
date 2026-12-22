"""The dashboard and served reports must treat cluster- and server-derived text as text."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from kubernetes.client.exceptions import ApiException

from signalpilot.config import get_settings
from signalpilot.models import Analysis, Finding, Severity, Target
from signalpilot.storage.analysis_store import AnalysisStore
from signalpilot.storage.database import connect
from signalpilot.web import app as web

PAYLOAD = "<img src=x onerror=alert(1)>"
SCRIPT = "<script>alert('stored')</script>"
OLD_HTML = f"<html><body>{SCRIPT}</body></html>"


@pytest.fixture
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    web._report_cache.clear()
    yield tmp_path
    get_settings.cache_clear()
    web._report_cache.clear()


@pytest.fixture
def client(data_dir: Path) -> TestClient:
    return TestClient(web.create_app())


def _analysis(analysis_id: str = "old1") -> Analysis:
    finding = Finding(
        id="f1", title="Stored finding", severity=Severity.HIGH, confidence=0.9, blast_radius=0.0,
        target=Target(kind="Pod", namespace="shop", name="api-1"), explanation=f"why {SCRIPT}",
    )
    return Analysis(
        id=analysis_id, ts=datetime(2026, 12, 22, 14, tzinfo=timezone.utc), namespace="shop",
        deploy_change=None, findings=[finding],
    )


# ── dashboard JavaScript ───────────────────────────────────────────────────


@pytest.mark.parametrize("sink", ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"])
def test_dashboard_has_no_html_parsing_sinks(client: TestClient, sink: str) -> None:
    assert sink not in client.get("/").text


_HARNESS = """
const vm = require('vm');
const script = require('fs').readFileSync(0, 'utf8');
const PAYLOAD = %(payload)s;
class El {
  constructor(tag) {
    this.tag = tag; this.children = []; this.style = {}; this.className = ''; this._text = '';
    this.value = ''; this.classList = { add() {}, remove() {}, toggle() {} };
  }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  set innerHTML(v) { throw new Error('innerHTML used: ' + v); }
  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.children.push(node); return node; }
  replaceChildren(...nodes) { this._text = ''; this.children = nodes; }
}
const elements = {};
const document = {
  getElementById: id => (elements[id] ??= new El('div')),
  createElement: tag => new El(tag),
};
const rec = { deployment: PAYLOAD, container: PAYLOAD, rationale: PAYLOAD, urgency: 'high' };
const responses = {
  '/api/namespaces': [PAYLOAD],
  '/api/deployments/shop': [PAYLOAD],
  '/api/sizing/shop': { warnings: [PAYLOAD], recommendations: [rec] },
  '/api/analyses': [{ id: 'a1', namespace: PAYLOAD, deployment: PAYLOAD, finding_count: 1 }],
  '/api/settings': {},
  '/health': { kube_reachable: true },
};
const fetch = async url => ({ ok: true, json: async () => responses[url] });
const context = vm.createContext({ document, fetch, console, setTimeout, clearTimeout,
  setInterval, clearInterval, encodeURIComponent, URLSearchParams });
vm.runInContext(script, context);
(async () => {
  await new Promise(r => setTimeout(r, 20));
  const out = {};
  out.namespaces = elements['ns'].children.map(o => [o.value, o.textContent]);
  elements['ns'].value = 'shop';
  await context.onNs();
  out.deployments = elements['dep'].children.map(o => [o.value, o.textContent]);
  await context.runSizing();
  out.sizing = elements['size-results'].textContent;
  out.recent = elements['recent'].textContent;
  context.setProg(10, PAYLOAD, 'collect', 1, 2, PAYLOAD);
  out.progress = elements['step-lbl'].textContent + elements['batch-lbl'].textContent;
  out.steps = elements['steps'].children.length;
  context.showErr(PAYLOAD);
  out.error = elements['err'].textContent;
  context.fetch = async () => { throw new Error(PAYLOAD); };
  await context.runSizing();
  out.sizingError = elements['size-results'].textContent;
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch(e => { console.error(e.stack); process.exit(1); });
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed to run the dashboard JS")
def test_dashboard_script_renders_untrusted_values_as_text(client: TestClient) -> None:
    script = re.search(r"<script>(.*)</script>", client.get("/").text, re.S)
    assert script is not None
    proc = subprocess.run(
        ["node", "-e", _HARNESS % {"payload": json.dumps(PAYLOAD)}],
        input=script.group(1), capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert [PAYLOAD, PAYLOAD] in out["namespaces"]
    assert [PAYLOAD, PAYLOAD] in out["deployments"]
    assert ["__all__", "All deployments (full scan)"] in out["deployments"]
    assert out["sizing"].count(PAYLOAD) == 4  # warning, deployment, container, rationale
    assert out["recent"].count(PAYLOAD) == 2
    assert out["progress"].count(PAYLOAD) == 2
    assert out["steps"] > 0
    assert PAYLOAD in out["error"]
    assert PAYLOAD in out["sizingError"]


def test_sse_error_is_delivered_as_data(client: TestClient) -> None:
    with (
        patch("signalpilot.web.app._load_kube"),
        patch("kubernetes.client.CoreV1Api") as core,
    ):
        core.return_value.read_namespace.side_effect = ApiException(status=500, reason=PAYLOAD)
        response = client.get("/analyze/stream", params={"namespace": "shop"})
    assert response.headers["content-type"].startswith("text/event-stream")
    events = [
        json.loads(line[len("data: "):])
        for line in response.text.splitlines() if line.startswith("data: ")
    ]
    assert events[-1] == {"type": "error", "message": f"K8s API error: {PAYLOAD}"}


# ── stored reports ─────────────────────────────────────────────────────────


def test_stored_report_is_rerendered_not_served_from_old_html(
    client: TestClient, data_dir: Path
) -> None:
    AnalysisStore().save(_analysis(), OLD_HTML)
    response = client.get("/analyze/result/old1")
    assert response.status_code == 200
    assert SCRIPT not in response.text
    assert "why &lt;script&gt;" in response.text


def test_legacy_on_disk_report_is_rerendered(client: TestClient, data_dir: Path) -> None:
    run_dir = data_dir / "analyses" / "legacy1"
    run_dir.mkdir(parents=True)
    (run_dir / "analysis.json").write_text(_analysis("legacy1").model_dump_json())
    (run_dir / "report.html").write_text(OLD_HTML)
    response = client.get("/analyze/result/legacy1")
    assert response.status_code == 200
    assert SCRIPT not in response.text
    assert "Stored finding" in response.text


def test_unreadable_stored_json_is_an_explicit_error(client: TestClient, data_dir: Path) -> None:
    AnalysisStore().save(_analysis(), OLD_HTML)
    with connect(data_dir) as conn:
        conn.execute("UPDATE analyses SET analysis_json = '{broken' WHERE id = 'old1'")
        conn.commit()
    response = client.get("/analyze/result/old1")
    assert response.status_code == 500
    assert "old1" in response.json()["detail"]
    assert "cannot be loaded" in response.json()["detail"]
    assert SCRIPT not in response.text


def test_report_html_without_json_is_an_explicit_error(client: TestClient, data_dir: Path) -> None:
    run_dir = data_dir / "analyses" / "orphan"
    run_dir.mkdir(parents=True)
    (run_dir / "report.html").write_text(OLD_HTML)
    response = client.get("/analyze/result/orphan")
    assert response.status_code == 500
    assert "analysis.json is missing" in response.json()["detail"]
    assert SCRIPT not in response.text


def test_unknown_report_is_still_404(client: TestClient) -> None:
    assert client.get("/analyze/result/nope").status_code == 404

"""Load-test mode endpoints (perfsage-spec protocols section 3) and the local-only guard."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from signalpilot.analysis.loadtest import LoadTestManager, SampleBatch
from signalpilot.analysis.options import AnalysisOptions
from signalpilot.config import Settings, get_settings
from signalpilot.models import Analysis
from signalpilot.web.app import create_app, sampled_kube_context

LOCAL = "http://127.0.0.1:8080"


def run_context(**update: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": "perfsage.run-context/1.0",
        "run_id": "run-42",
        "project": "checkout",
        "sut": {"k8s": {"namespace": "shop"}},
    }
    doc.update(update)
    return doc


class QuietSampler:
    def sample(self, since_seconds: int) -> SampleBatch:
        return SampleBatch(signals=[], logs={}, failures=[])


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc) - timedelta(minutes=30)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def analysed() -> list[AnalysisOptions]:
    return []


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, analysed: list[AnalysisOptions], clock: Clock
) -> TestClient:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()

    def analyse(options: AnalysisOptions) -> Analysis:
        analysed.append(options)
        return Analysis(
            id=options.analysis_id or "x", ts=clock.now, namespace=options.namespace,
            deploy_change=None,
        )

    manager = LoadTestManager(
        sampler_factory=lambda ns, dep: QuietSampler(), analyse=analyse, interval_s=0.01, now=clock
    )
    yield TestClient(create_app(loadtest=manager), base_url=LOCAL)
    manager.shutdown()
    get_settings.cache_clear()


def wait_for_state(client: TestClient, run_id: str, state: str) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    while True:
        body = client.get(f"/api/loadtest/runs/{run_id}").json()
        if body["state"] == state:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"run stayed {body}")
        time.sleep(0.01)


def test_start_end_and_status_follow_the_protocol(
    client: TestClient, analysed: list[AnalysisOptions], clock: Clock
) -> None:
    started = client.post("/api/loadtest/runs", json=run_context())
    assert started.status_code == 201
    assert started.json() == {"run_id": "run-42"}

    running = client.get("/api/loadtest/runs/run-42")
    assert running.status_code == 200
    assert running.json() == {"run_id": "run-42", "state": "running", "analysis_id": None, "error": None}

    clock.now += timedelta(minutes=10)
    ended = client.post("/api/loadtest/runs/run-42/end")
    assert ended.status_code == 202
    assert set(ended.json()) == {"run_id", "analysis_id"}
    analysis_id = ended.json()["analysis_id"]
    assert analysis_id

    done = wait_for_state(client, "run-42", "done")
    assert done == {"run_id": "run-42", "state": "done", "analysis_id": analysis_id, "error": None}
    assert analysed[0].window is not None
    assert analysed[0].window.end - analysed[0].window.start == timedelta(minutes=10)
    assert analysed[0].run_id == "run-42"


def test_end_accepts_an_explicit_rfc3339_end(
    client: TestClient, analysed: list[AnalysisOptions], clock: Clock
) -> None:
    start = clock.now
    client.post("/api/loadtest/runs", json=run_context())
    clock.now += timedelta(minutes=10)
    end = (start + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    response = client.post("/api/loadtest/runs/run-42/end", json={"end": end})
    assert response.status_code == 202
    wait_for_state(client, "run-42", "done")
    assert analysed[0].window is not None
    assert analysed[0].window.end - analysed[0].window.start == timedelta(minutes=5)


def test_repeated_start_returns_the_same_run(client: TestClient) -> None:
    assert client.post("/api/loadtest/runs", json=run_context()).status_code == 201
    again = client.post("/api/loadtest/runs", json=run_context())
    assert again.status_code == 201
    assert again.json() == {"run_id": "run-42"}


@pytest.mark.parametrize(
    ("body", "status", "detail"),
    [
        (run_context(sut={"k8s": {}}), 422, "sut.k8s.namespace"),
        ({"schema": "perfsage.run-context/1.0", "project": "p"}, 422, "run_id"),
        (["not", "an", "object"], 422, "JSON object"),
    ],
)
def test_invalid_run_context_is_rejected_with_the_reason(
    client: TestClient, body: Any, status: int, detail: str
) -> None:
    response = client.post("/api/loadtest/runs", json=body)
    assert response.status_code == status
    assert detail in response.json()["detail"]


def test_non_json_and_oversized_bodies_are_rejected(client: TestClient) -> None:
    text = client.post(
        "/api/loadtest/runs", content=json.dumps(run_context()), headers={"Content-Type": "text/plain"}
    )
    assert text.status_code == 415
    broken = client.post(
        "/api/loadtest/runs", content="{", headers={"Content-Type": "application/json"}
    )
    assert broken.status_code == 400
    assert "not valid JSON" in broken.json()["detail"]
    huge = client.post("/api/loadtest/runs", json=run_context(tags={"x": "y" * 70_000}))
    assert huge.status_code == 413
    empty = client.post("/api/loadtest/runs", headers={"Content-Type": "application/json"})
    assert empty.status_code == 422
    declared = client.post(
        "/api/loadtest/runs", content="{}",
        headers={"Content-Type": "application/json", "Content-Length": "10000000"},
    )
    assert declared.status_code == 413

    def chunks():
        yield b'{"tags": "'
        for _ in range(100):
            yield b"y" * 1024
        yield b'"}'

    streamed = client.post(
        "/api/loadtest/runs", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert streamed.status_code == 413
    assert "over the 65536-byte limit" in streamed.json()["detail"]


def test_unknown_run_is_404(client: TestClient) -> None:
    assert client.get("/api/loadtest/runs/nope").status_code == 404
    assert client.post("/api/loadtest/runs/nope/end").status_code == 404


def test_bad_end_is_422(client: TestClient, clock: Clock) -> None:
    client.post("/api/loadtest/runs", json=run_context())
    clock.now += timedelta(minutes=1)
    response = client.post("/api/loadtest/runs/run-42/end", json={"end": "2001-01-01T00:00:00Z"})
    assert response.status_code == 422
    assert "not after the run start" in response.json()["detail"]
    assert client.get("/api/loadtest/runs/run-42").json()["state"] == "running"


class TestLocalOnly:
    @pytest.fixture
    def plain(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
        monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
        monkeypatch.delenv("SIGNALPILOT_WEB_ALLOWED_HOSTS", raising=False)
        get_settings.cache_clear()
        yield TestClient(create_app(), base_url=LOCAL)
        get_settings.cache_clear()

    @pytest.mark.parametrize(
        "host", ["127.0.0.1:8080", "localhost:8080", "[::1]:8080", "LOCALHOST", "127.0.0.1"]
    )
    def test_loopback_hosts_are_served(self, plain: TestClient, host: str) -> None:
        assert plain.get("/api/loadtest/runs/x", headers={"Host": host}).status_code == 404

    @pytest.mark.parametrize("host", ["evil.example.com", "evil.example.com:8080", "10.0.0.5:8080", "", "a b"])
    def test_other_hosts_are_refused_to_stop_dns_rebinding(self, plain: TestClient, host: str) -> None:
        response = plain.post("/api/loadtest/runs", json=run_context(), headers={"Host": host})
        assert response.status_code == 400
        assert "Host" in response.json()["detail"]

    @pytest.mark.parametrize("origin", ["http://evil.example.com", "null", "http://127.0.0.1:9999"])
    def test_cross_origin_requests_are_refused(self, plain: TestClient, origin: str) -> None:
        response = plain.post("/api/loadtest/runs", json=run_context(), headers={"Origin": origin})
        assert response.status_code == 403
        assert "Origin" in response.json()["detail"]
        settings = plain.post("/api/settings", json={"llm_provider": "x"}, headers={"Origin": origin})
        assert settings.status_code == 403

    @pytest.mark.parametrize("site", ["cross-site", "same-site"])
    @pytest.mark.parametrize(
        ("path", "mode"),
        [("/api/loadtest/runs/x", "no-cors"), ("/analyze?namespace=shop", "no-cors"),
         ("/analyze?namespace=shop", "navigate"), ("/analyze/stream?namespace=shop", "navigate")],
    )
    def test_requests_started_by_other_sites_are_refused(
        self, plain: TestClient, site: str, path: str, mode: str
    ) -> None:
        response = plain.get(path, headers={"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode})
        assert response.status_code == 403
        assert "Sec-Fetch-Site" in response.json()["detail"]

    def test_links_from_other_sites_may_open_the_dashboard(self, plain: TestClient) -> None:
        headers = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
        assert plain.get("/", headers=headers).status_code == 200
        assert plain.get("/analyze/result/nope", headers=headers).status_code == 404

    @pytest.mark.parametrize("dest", ["iframe", "frame", "embed", "object", ""])
    def test_other_sites_cannot_frame_the_dashboard(self, plain: TestClient, dest: str) -> None:
        headers = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": dest}
        assert plain.get("/", headers=headers).status_code == 403

    def test_pages_forbid_framing(self, plain: TestClient) -> None:
        response = plain.get("/")
        assert response.headers["X-Frame-Options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]

    def test_same_origin_requests_are_served(self, plain: TestClient) -> None:
        response = plain.get("/api/loadtest/runs/x", headers={"Origin": LOCAL})
        assert response.status_code == 404

    def test_extra_allowed_hosts(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
        get_settings.cache_clear()
        client = TestClient(create_app(allowed_hosts=["perf-lab.internal"]), base_url="http://perf-lab.internal")
        assert client.get("/api/loadtest/runs/x").status_code == 404
        assert client.get("/api/loadtest/runs/x", headers={"Host": "localhost"}).status_code == 400
        get_settings.cache_clear()


class TestSampledContext:
    KUBECONFIG = """apiVersion: v1
kind: Config
current-context: lab
contexts:
- name: lab
  context: {cluster: c, user: u}
- name: prod
  context: {cluster: c, user: u}
clusters:
- name: c
  cluster: {server: "https://127.0.0.1:6443"}
users:
- name: u
  user: {token: t}
"""

    @pytest.fixture
    def kubeconfig(self, tmp_path: Path) -> str:
        path = tmp_path / "config"
        path.write_text(self.KUBECONFIG)
        return str(path)

    @pytest.fixture
    def in_cluster(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from kubernetes.config import incluster_config

        token, ca = tmp_path / "token", tmp_path / "ca.crt"
        token.write_text("t")
        ca.write_text("c")
        monkeypatch.setenv(incluster_config.SERVICE_HOST_ENV_NAME, "10.0.0.1")
        monkeypatch.setenv(incluster_config.SERVICE_PORT_ENV_NAME, "443")
        monkeypatch.setattr(incluster_config, "SERVICE_TOKEN_FILENAME", str(token))
        monkeypatch.setattr(incluster_config, "SERVICE_CERT_FILENAME", str(ca))

    def test_current_context_of_the_configured_kubeconfig(self, kubeconfig: str) -> None:
        assert sampled_kube_context(Settings(kubeconfig=kubeconfig)) == "lab"

    def test_configured_context_wins(self, kubeconfig: str) -> None:
        assert sampled_kube_context(Settings(kubeconfig=kubeconfig, kube_context="prod")) == "prod"

    def test_kubeconfig_file_wins_over_in_cluster(self, kubeconfig: str, in_cluster: None) -> None:
        assert sampled_kube_context(Settings(kubeconfig=kubeconfig)) == "lab"

    def test_in_cluster_has_no_context(self, in_cluster: None, kubeconfig: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("kubernetes.config.kube_config.KUBE_CONFIG_DEFAULT_LOCATION", kubeconfig)
        assert sampled_kube_context(Settings(kube_context="prod")) is None

    def test_incomplete_in_cluster_setup_falls_back_to_the_kubeconfig(
        self, in_cluster: None, kubeconfig: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from kubernetes.config import incluster_config

        monkeypatch.setattr(incluster_config, "SERVICE_CERT_FILENAME", str(tmp_path / "no-ca"))
        monkeypatch.setattr("kubernetes.config.kube_config.KUBE_CONFIG_DEFAULT_LOCATION", kubeconfig)
        assert sampled_kube_context(Settings()) == "lab"

    def test_unknown_without_a_kubeconfig(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr("kubernetes.config.kube_config.KUBE_CONFIG_DEFAULT_LOCATION", str(tmp_path / "missing"))
        assert sampled_kube_context(Settings()) is None


def test_allowed_hosts_setting_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SIGNALPILOT_WEB_ALLOWED_HOSTS", '["perf-lab.internal"]')
    get_settings.cache_clear()
    try:
        assert get_settings().web_allowed_hosts == ["perf-lab.internal"]
    finally:
        get_settings.cache_clear()


class TestServeCommand:
    @pytest.fixture
    def served(self, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
        import uvicorn

        captured: dict[str, Any] = {}

        def fake_run(app: Any, host: str, port: int) -> None:
            captured.update(app=app, host=host, port=port)

        monkeypatch.setattr(uvicorn, "run", fake_run)
        monkeypatch.delenv("SIGNALPILOT_WEB_ALLOWED_HOSTS", raising=False)
        get_settings.cache_clear()
        yield captured
        get_settings.cache_clear()

    @staticmethod
    def allowed(app: Any) -> frozenset[str]:
        from signalpilot.web.app import LocalOnlyMiddleware

        for middleware in app.user_middleware:
            if middleware.cls is LocalOnlyMiddleware:
                return frozenset(middleware.kwargs["allowed_hosts"])
        raise AssertionError("LocalOnlyMiddleware is not installed")

    @pytest.mark.parametrize("command", ["serve", "ui"])
    def test_serve_and_ui_answer_loopback_only_by_default(self, served: dict[str, Any], command: str) -> None:
        from typer.testing import CliRunner

        from signalpilot.cli import app

        result = CliRunner().invoke(app, [command, "--port", "9001"])
        assert result.exit_code == 0, result.output
        assert served["host"] == "127.0.0.1" and served["port"] == 9001
        assert self.allowed(served["app"]) == {"127.0.0.1", "localhost", "::1"}

    def test_allow_host_and_bound_address_are_added(self, served: dict[str, Any]) -> None:
        from typer.testing import CliRunner

        from signalpilot.cli import app

        result = CliRunner().invoke(
            app, ["ui", "--host", "10.1.2.3", "--allow-host", "perf-lab.internal", "--allow-host", "jenkins"]
        )
        assert result.exit_code == 0, result.output
        assert self.allowed(served["app"]) >= {"10.1.2.3", "perf-lab.internal", "jenkins", "localhost"}

    def test_wildcard_bind_is_not_an_allowed_host(self, served: dict[str, Any]) -> None:
        from typer.testing import CliRunner

        from signalpilot.cli import app

        result = CliRunner().invoke(app, ["serve", "--host", "0.0.0.0"])
        assert result.exit_code == 0, result.output
        assert "0.0.0.0" not in self.allowed(served["app"])
        assert "--allow-host" in result.output

"""Conservative redaction of malformed Prometheus URLs and safe credential clearing."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from signalpilot.cli import app
from signalpilot.collectors.prometheus import (
    REDACTED_URL,
    PrometheusCollector,
    PrometheusQueryError,
    split_userinfo,
)
from signalpilot.config import Settings, get_settings
from signalpilot.storage.config_store import UserConfig, load_user_config, save_user_config
from signalpilot.web.app import create_app

GET = "signalpilot.collectors.prometheus.httpx.get"
MALFORMED = [
    "http://u:12#x@prom:9090",
    "http://u:12/x@prom:9090",
    "http://u:?abc@prom:9090",
]
QUERY_AT = "http://prom:9090/p?x=a@b"


@pytest.fixture
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


@pytest.mark.parametrize("url", MALFORMED)
def test_malformed_url_is_redacted_entirely(url: str) -> None:
    assert split_userinfo(url) == (REDACTED_URL, None)
    assert split_userinfo(REDACTED_URL) == (REDACTED_URL, None)


def test_at_sign_in_the_query_of_a_valid_url_is_kept() -> None:
    assert split_userinfo(QUERY_AT) == (QUERY_AT, None)


@pytest.mark.parametrize("url", MALFORMED)
def test_malformed_url_is_never_requested_or_reported(url: str) -> None:
    collector = PrometheusCollector(Settings(prometheus_url=url))
    with patch(GET) as get:
        assert collector.is_available() is False
        with pytest.raises(PrometheusQueryError) as error:
            collector.collect("shop")
    get.assert_not_called()
    text = f"{error.value} {collector.unavailable_reason} {collector.tried_urls}"
    assert "u:" not in text and "abc" not in text
    assert "percent-encode" in text


def test_query_at_url_is_still_requested() -> None:
    collector = PrometheusCollector(Settings(prometheus_url=QUERY_AT))
    with patch(GET, return_value=MagicMock(status_code=200)) as get:
        assert collector.is_available()
    assert get.call_args.args[0] == f"{QUERY_AT}/api/v1/query"


@pytest.mark.parametrize("url", MALFORMED)
def test_saving_a_malformed_url_is_rejected(data_dir: Path, url: str) -> None:
    client = TestClient(create_app())
    response = client.post("/api/settings", json={"prometheus_url": url})
    assert response.status_code == 400
    assert "percent-encode" in response.json()["detail"]
    assert url not in response.text
    result = CliRunner().invoke(app, ["config", "set", "prometheus-url", url])
    assert result.exit_code == 2, result.exception
    assert "percent-encode" in result.output and url not in result.output
    assert load_user_config(data_dir).prometheus_url is None


def test_valid_urls_can_still_be_saved(data_dir: Path) -> None:
    for url in (QUERY_AT, "http://u:12%23x@prom:9090"):
        result = CliRunner().invoke(app, ["config", "set", "prometheus-url", url])
        assert result.exit_code == 0, result.output
        assert load_user_config(data_dir).prometheus_url == url


@pytest.mark.parametrize("submitted", [{}, {"prometheus_url": REDACTED_URL}])
def test_clearing_a_malformed_stored_url_stores_nothing(
    data_dir: Path, submitted: dict[str, str]
) -> None:
    save_user_config(data_dir, UserConfig(prometheus_url=MALFORMED[0]))
    client = TestClient(create_app())
    assert client.get("/api/settings").json()["prometheus_url"] == REDACTED_URL
    response = client.post(
        "/api/settings", json={**submitted, "clear_prometheus_credentials": True}
    )
    assert response.status_code == 200, response.text
    assert load_user_config(data_dir).prometheus_url is None


def test_saving_the_shown_placeholder_keeps_the_stored_url(data_dir: Path) -> None:
    save_user_config(data_dir, UserConfig(prometheus_url=MALFORMED[0]))
    client = TestClient(create_app())
    response = client.post("/api/settings", json={"prometheus_url": REDACTED_URL})
    assert response.status_code == 200
    assert load_user_config(data_dir).prometheus_url == MALFORMED[0]


def test_clear_checkbox_keeps_newly_typed_credentials(data_dir: Path) -> None:
    save_user_config(data_dir, UserConfig(prometheus_url="http://old:secret@prom:9090"))
    client = TestClient(create_app())
    typed = "http://new:fresh@prom:9090"
    response = client.post(
        "/api/settings",
        json={"prometheus_url": typed, "clear_prometheus_credentials": True},
    )
    assert response.status_code == 200
    assert load_user_config(data_dir).prometheus_url == typed

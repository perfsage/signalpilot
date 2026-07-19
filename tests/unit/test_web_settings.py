from fastapi.testclient import TestClient

from signalpilot.web.app import create_app


class TestWebSettings:
    def test_post_settings_accepts_json_body(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
        from signalpilot.config import get_settings

        get_settings.cache_clear()

        client = TestClient(create_app())
        resp = client.post(
            "/api/settings",
            json={
                "llm_provider": "openai",
                "llm_model": "gpt-4o-mini",
                "llm_api_key": "sk-test-key",
                "prometheus_url": "http://prom:9090",
                "default_git_repo": "/tmp/repo",
                "auto_ai_narrative": True,
            },
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "ok"

        get_settings.cache_clear()
        settings = get_settings()
        assert settings.llm_provider == "openai"
        assert settings.prometheus_url == "http://prom:9090"

    def test_list_analyses_empty(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
        from signalpilot.config import get_settings

        get_settings.cache_clear()
        client = TestClient(create_app())
        assert client.get("/api/analyses").json() == []

    def test_settings_includes_llm_deps_flag(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv("SIGNALPILOT_DATA_DIR", str(tmp_path))
        from signalpilot.config import get_settings

        get_settings.cache_clear()
        client = TestClient(create_app())
        resp = client.get("/api/settings")
        assert resp.status_code == 200
        data = resp.json()
        assert "llm_deps_installed" in data
        assert "llm_install_hint" in data

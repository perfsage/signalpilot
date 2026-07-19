from pathlib import Path

from signalpilot.storage.config_store import UserConfig, load_user_config, save_user_config


class TestConfigStore:
    def test_round_trip(self, tmp_path: Path) -> None:
        cfg = UserConfig(
            llm_provider="openai",
            llm_model="gpt-4o-mini",
            llm_api_key="sk-test",
            prometheus_url="http://prom:9090",
            default_git_repo="/path/to/repo",
        )
        save_user_config(tmp_path, cfg)
        loaded = load_user_config(tmp_path)
        assert loaded.llm_provider == "openai"
        assert loaded.prometheus_url == "http://prom:9090"
        assert loaded.default_git_repo == "/path/to/repo"
        assert loaded.llm_api_key == "sk-test"

    def test_missing_file_returns_defaults(self, tmp_path: Path) -> None:
        cfg = load_user_config(tmp_path)
        assert cfg.llm_provider is None
        assert cfg.git_repos == {}

    def test_resolve_git_repo(self) -> None:
        cfg = UserConfig(
            default_git_repo="/default",
            git_repos={"prod/my-app": "/specific"},
        )
        assert cfg.resolve_git_repo("prod", "my-app") == "/specific"
        assert cfg.resolve_git_repo("prod", "other") == "/default"
        assert cfg.resolve_git_repo("staging", None) == "/default"

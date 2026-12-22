"""Durable user configuration in SQLite (with legacy config.json import)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

from signalpilot.storage.database import config_get, config_set, migrate_json_config_to_sqlite


class UserConfig(BaseModel):
    """Settings saved via CLI or web UI (merged over env on load)."""

    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None
    prometheus_url: Optional[str] = None
    default_git_repo: Optional[str] = None
    git_repos: dict[str, str] = Field(default_factory=dict)
    auto_ai_narrative: bool = False

    def resolve_git_repo(
        self,
        namespace: str,
        deployment: Optional[str] = None,
    ) -> Optional[str]:
        if deployment:
            key = f"{namespace}/{deployment}"
            if key in self.git_repos:
                return self.git_repos[key]
        ns_wildcard = f"{namespace}/*"
        if ns_wildcard in self.git_repos:
            return self.git_repos[ns_wildcard]
        return self.default_git_repo


def load_user_config(data_dir: Path) -> UserConfig:
    if not (data_dir / "signalpilot.db").exists() and not (data_dir / "config.json").exists():
        # Nothing saved yet: do not create the data directory just to read defaults.
        return UserConfig()
    data_dir.mkdir(parents=True, exist_ok=True)
    migrate_json_config_to_sqlite(data_dir)

    raw = config_get("user_config", data_dir)
    if raw:
        try:
            return UserConfig.model_validate_json(raw)
        except Exception:
            pass

    legacy = data_dir / "config.json"
    if legacy.exists():
        try:
            cfg = UserConfig.model_validate_json(legacy.read_text(encoding="utf-8"))
            save_user_config(data_dir, cfg)
            return cfg
        except Exception:
            pass
    return UserConfig()


def save_user_config(data_dir: Path, cfg: UserConfig) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    payload = cfg.model_dump_json()
    config_set("user_config", payload, data_dir)
    # Keep a redacted-friendly mirror for operators who inspect files
    legacy = data_dir / "config.json"
    legacy.write_text(payload, encoding="utf-8")
    os.chmod(legacy, 0o600)

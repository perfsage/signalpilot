"""SQLite persistence for analyses and configuration."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional


def db_path(data_dir: Optional[Path] = None) -> Path:
    if data_dir is None:
        from signalpilot.config import get_settings

        root = Path(get_settings().data_dir)
    else:
        root = data_dir
    root.mkdir(parents=True, exist_ok=True)
    return root / "signalpilot.db"


_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    namespace TEXT NOT NULL,
    deployment TEXT,
    finding_count INTEGER NOT NULL DEFAULT 0,
    top_severity TEXT,
    degraded INTEGER NOT NULL DEFAULT 0,
    ai_polished INTEGER NOT NULL DEFAULT 0,
    analysis_json TEXT NOT NULL,
    report_html TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_analyses_ts ON analyses(ts DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_ns ON analyses(namespace);

CREATE TABLE IF NOT EXISTS config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@contextmanager
def connect(data_dir: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    path = db_path(data_dir)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(_SCHEMA)
        conn.commit()
        yield conn
    finally:
        conn.close()


def init_db(data_dir: Optional[Path] = None) -> Path:
    with connect(data_dir) as conn:
        conn.commit()
    return db_path(data_dir)


def config_get(key: str, data_dir: Optional[Path] = None) -> Optional[str]:
    with connect(data_dir) as conn:
        row = conn.execute("SELECT value FROM config WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None


def config_set(key: str, value: str, data_dir: Optional[Path] = None) -> None:
    with connect(data_dir) as conn:
        conn.execute(
            "INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        conn.commit()


def config_get_all(data_dir: Optional[Path] = None) -> dict[str, str]:
    with connect(data_dir) as conn:
        rows = conn.execute("SELECT key, value FROM config").fetchall()
        return {row["key"]: row["value"] for row in rows}


def config_set_many(values: dict[str, str], data_dir: Optional[Path] = None) -> None:
    with connect(data_dir) as conn:
        for key, value in values.items():
            conn.execute(
                "INSERT INTO config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
        conn.commit()


def migrate_json_config_to_sqlite(data_dir: Path) -> None:
    """One-time import from legacy config.json."""
    if config_get("user_config", data_dir):
        return
    legacy = data_dir / "config.json"
    if not legacy.exists():
        return
    try:
        config_set("user_config", legacy.read_text(encoding="utf-8"), data_dir)
    except Exception:
        return

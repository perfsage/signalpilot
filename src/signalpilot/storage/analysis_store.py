"""SQLite-backed analysis persistence with filesystem artifact migration."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from signalpilot.models import Analysis, Severity
from signalpilot.storage.database import connect, init_db


class StoredAnalysisError(RuntimeError):
    """A persisted analysis exists but cannot be turned back into an Analysis."""


@dataclass
class AnalysisRecord:
    """Lightweight index entry for listing saved analyses."""

    id: str
    ts: datetime
    namespace: str
    deployment: Optional[str]
    finding_count: int
    top_severity: Optional[str]
    degraded: bool = False
    ai_polished: bool = False


class AnalysisStore:
    """Persist analyses in ``{data_dir}/signalpilot.db`` (SQLite)."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        if data_dir is None:
            from signalpilot.config import get_settings

            self._data_dir = Path(get_settings().data_dir)
        else:
            self._data_dir = data_dir
        self._artifacts = self._data_dir / "analyses"
        self._artifacts.mkdir(parents=True, exist_ok=True)
        init_db(self._data_dir)
        self._migrate_filesystem_index()

    def save(
        self,
        analysis: Analysis,
        html: str,
        timeline_path: Optional[Path] = None,
    ) -> Path:
        """Upsert analysis JSON + HTML report in SQLite; timeline Parquet on disk."""
        run_dir = self._artifacts / analysis.id
        run_dir.mkdir(parents=True, exist_ok=True)

        if timeline_path and timeline_path.exists():
            shutil.copy2(timeline_path, run_dir / "timeline.parquet")

        top_sev = _top_severity(analysis)
        with connect(self._data_dir) as conn:
            conn.execute(
                """
                INSERT INTO analyses (
                    id, ts, namespace, deployment, finding_count, top_severity,
                    degraded, ai_polished, analysis_json, report_html
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    ts = excluded.ts,
                    namespace = excluded.namespace,
                    deployment = excluded.deployment,
                    finding_count = excluded.finding_count,
                    top_severity = excluded.top_severity,
                    degraded = excluded.degraded,
                    ai_polished = excluded.ai_polished,
                    analysis_json = excluded.analysis_json,
                    report_html = excluded.report_html
                """,
                (
                    analysis.id,
                    analysis.ts.isoformat(),
                    analysis.namespace,
                    analysis.deployment,
                    len(analysis.findings),
                    top_sev,
                    int(analysis.degraded),
                    int(analysis.ai_polished),
                    analysis.model_dump_json(),
                    html,
                ),
            )
            conn.commit()
        return run_dir / "analysis.json"

    def load(self, analysis_id: str) -> Optional[Analysis]:
        with connect(self._data_dir) as conn:
            row = conn.execute(
                "SELECT analysis_json FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        if not row:
            return self._load_legacy_file(analysis_id)
        try:
            return Analysis.model_validate_json(row["analysis_json"])
        except Exception:
            return None

    def load_strict(self, analysis_id: str) -> Optional[Analysis]:
        """Like ``load``, but raise instead of hiding an unreadable stored analysis.

        Returns None only when nothing is stored under *analysis_id*.
        """
        with connect(self._data_dir) as conn:
            row = conn.execute(
                "SELECT analysis_json FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        run_dir = self._artifacts / analysis_id
        json_path = run_dir / "analysis.json"
        if not row and not json_path.exists():
            if (run_dir / "report.html").exists():
                raise StoredAnalysisError(
                    f"Stored analysis '{analysis_id}' cannot be loaded: {json_path} is missing"
                )
            return None
        try:
            payload = row["analysis_json"] if row else json_path.read_text(encoding="utf-8")
            return Analysis.model_validate_json(payload)
        except (OSError, ValueError) as exc:
            raise StoredAnalysisError(
                f"Stored analysis '{analysis_id}' cannot be loaded: {str(exc)[:300]}"
            ) from exc

    def load_html(self, analysis_id: str) -> Optional[str]:
        with connect(self._data_dir) as conn:
            row = conn.execute(
                "SELECT report_html FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        if row:
            return row["report_html"]
        legacy = self._artifacts / analysis_id / "report.html"
        return legacy.read_text(encoding="utf-8") if legacy.exists() else None

    def list_records(
        self,
        namespace: Optional[str] = None,
        limit: int = 50,
    ) -> list[AnalysisRecord]:
        query = """
            SELECT id, ts, namespace, deployment, finding_count, top_severity,
                   degraded, ai_polished
            FROM analyses
        """
        params: list = []
        if namespace:
            query += " WHERE namespace = ?"
            params.append(namespace)
        query += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)

        with connect(self._data_dir) as conn:
            rows = conn.execute(query, params).fetchall()

        return [_row_to_record(row) for row in rows]

    def recent_for_deployment(
        self,
        namespace: str,
        deployment: str,
        limit: int = 3,
    ) -> list[Analysis]:
        out: list[Analysis] = []
        for rec in self.list_records(namespace=namespace, limit=limit * 10):
            if rec.deployment != deployment:
                continue
            loaded = self.load(rec.id)
            if loaded:
                out.append(loaded)
            if len(out) >= limit:
                break
        return out

    def list_ids(self) -> list[str]:
        return [r.id for r in self.list_records(limit=10_000)]

    def _load_legacy_file(self, analysis_id: str) -> Optional[Analysis]:
        path = self._artifacts / analysis_id / "analysis.json"
        if not path.exists():
            return None
        try:
            analysis = Analysis.model_validate_json(path.read_text(encoding="utf-8"))
            html = self._artifacts / analysis_id / "report.html"
            html_text = html.read_text(encoding="utf-8") if html.exists() else generate_html_placeholder(analysis)
            self.save(analysis, html_text)
            return analysis
        except Exception:
            return None

    def _migrate_filesystem_index(self) -> None:
        """Import legacy per-directory analyses into SQLite if missing."""
        if not self._artifacts.exists():
            return
        with connect(self._data_dir) as conn:
            count = conn.execute("SELECT COUNT(*) AS c FROM analyses").fetchone()["c"]
        if count > 0:
            # Still import any on-disk runs not yet in DB
            pass
        for sub in self._artifacts.iterdir():
            if not sub.is_dir():
                continue
            analysis_id = sub.name
            json_path = sub / "analysis.json"
            html_path = sub / "report.html"
            if not json_path.exists():
                continue
            with connect(self._data_dir) as conn:
                exists = conn.execute(
                    "SELECT 1 FROM analyses WHERE id = ?", (analysis_id,)
                ).fetchone()
            if exists:
                continue
            try:
                analysis = Analysis.model_validate_json(json_path.read_text(encoding="utf-8"))
                html = (
                    html_path.read_text(encoding="utf-8")
                    if html_path.exists()
                    else generate_html_placeholder(analysis)
                )
                self.save(analysis, html, sub / "timeline.parquet" if (sub / "timeline.parquet").exists() else None)
            except Exception:
                continue

        # Legacy index.json entries
        index_path = self._artifacts / "index.json"
        if index_path.exists():
            try:
                items = json.loads(index_path.read_text(encoding="utf-8"))
                for item in items:
                    aid = item.get("id")
                    if aid:
                        self._load_legacy_file(aid)
            except Exception:
                pass


def _top_severity(analysis: Analysis) -> Optional[str]:
    if not analysis.findings:
        return None
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    for sev in order:
        if any(f.severity == sev for f in analysis.findings):
            return sev.value
    return None


def _row_to_record(row) -> AnalysisRecord:
    return AnalysisRecord(
        id=row["id"],
        ts=datetime.fromisoformat(row["ts"]),
        namespace=row["namespace"],
        deployment=row["deployment"],
        finding_count=row["finding_count"],
        top_severity=row["top_severity"],
        degraded=bool(row["degraded"]),
        ai_polished=bool(row["ai_polished"]),
    )


def generate_html_placeholder(analysis: Analysis) -> str:
    from signalpilot.report.html import generate_html_report

    return generate_html_report(analysis)

"""SQLite database connection, migration runner, and repository helpers."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Thin SQLite wrapper with ordered SQL migrations and retention cleanup."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._migrations_dir = Path(__file__).resolve().parent.parent / "migrations"

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def run_migrations(self) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version TEXT PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                """
            )
            applied = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for sql_file in sorted(self._migrations_dir.glob("*.sql")):
                version = sql_file.name
                if version in applied:
                    continue
                sql = sql_file.read_text(encoding="utf-8")
                conn.executescript(sql)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (version, utc_now_iso()),
                )

    def add_audit_log(
        self,
        *,
        action: str,
        detail: str,
        user_id: str | None = None,
        investigation_id: str | None = None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (id, user_id, investigation_id, action, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), user_id, investigation_id, action, detail, utc_now_iso()),
            )

    def add_evidence(
        self,
        *,
        investigation_id: str,
        source: str,
        category: str,
        title: str,
        detail: str,
        severity: str,
        raw_data: dict[str, Any] | None = None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO investigation_evidence
                (id, investigation_id, source, category, title, detail, severity, raw_data_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    investigation_id,
                    source,
                    category,
                    title,
                    detail,
                    severity,
                    json.dumps(raw_data) if raw_data is not None else None,
                    utc_now_iso(),
                ),
            )

    def purge_expired_investigations(self) -> int:
        now = utc_now_iso()
        with self.connect() as conn:
            cursor = conn.execute(
                "DELETE FROM investigations WHERE expires_at <= ?",
                (now,),
            )
            return cursor.rowcount

    @staticmethod
    def compute_expiry_iso(retention_days: int) -> str:
        days = max(1, min(retention_days, 365))
        return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()

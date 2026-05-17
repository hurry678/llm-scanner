"""SQLite-backed persistent store for scan results."""

from datetime import datetime
from pathlib import Path

import aiosqlite

from llm_scanner.core.models import ScanReport, ScanStatus


class ScanStore:
    """Persistent scan result store backed by SQLite.

    Replaces the in-memory dict with a file-backed database so scan
    history survives server restarts.
    """

    def __init__(self, db_path: str | Path = "llm_scanner.db"):
        self._db_path = Path(db_path)
        self._conn: aiosqlite.Connection | None = None

    async def _get_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            self._conn = await aiosqlite.connect(str(self._db_path))
            self._conn.row_factory = aiosqlite.Row
            await self._conn.execute("PRAGMA journal_mode=WAL")
            await self._conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id       TEXT PRIMARY KEY,
                    status        TEXT NOT NULL DEFAULT 'pending',
                    target_name   TEXT NOT NULL,
                    model         TEXT NOT NULL,
                    progress_completed INTEGER DEFAULT 0,
                    progress_total     INTEGER DEFAULT 0,
                    risk_score    REAL,
                    created_at    TEXT NOT NULL,
                    duration_seconds REAL,
                    error         TEXT,
                    report_json   TEXT
                )
            """)
            await self._conn.commit()
        return self._conn

    async def create(self, scan_id: str, target_name: str, model: str) -> dict:
        db = await self._get_conn()
        created_at = datetime.now().isoformat()
        await db.execute(
            "INSERT INTO scans (scan_id, status, target_name, model, created_at) "
            "VALUES (?, 'pending', ?, ?, ?)",
            (scan_id, target_name, model, created_at),
        )
        await db.commit()
        return {
            "scan_id": scan_id,
            "status": "pending",
            "target_name": target_name,
            "model": model,
            "progress_completed": 0,
            "progress_total": 0,
            "risk_score": None,
            "created_at": created_at,
            "duration_seconds": None,
            "error": None,
            "report_json": None,
        }

    async def update_status(self, scan_id: str, status: ScanStatus) -> None:
        db = await self._get_conn()
        await db.execute(
            "UPDATE scans SET status = ? WHERE scan_id = ?",
            (status.value, scan_id),
        )
        await db.commit()

    async def update_progress(self, scan_id: str, completed: int, total: int) -> None:
        db = await self._get_conn()
        await db.execute(
            "UPDATE scans SET progress_completed = ?, progress_total = ? WHERE scan_id = ?",
            (completed, total, scan_id),
        )
        await db.commit()

    async def set_report(self, scan_id: str, report: ScanReport) -> None:
        db = await self._get_conn()
        await db.execute(
            "UPDATE scans SET status = ?, risk_score = ?, duration_seconds = ?, "
            "progress_completed = ?, progress_total = ?, report_json = ? "
            "WHERE scan_id = ?",
            (
                report.status.value,
                report.risk_score,
                report.duration_seconds,
                report.total_attacks,
                report.total_attacks,
                report.model_dump_json(),
                scan_id,
            ),
        )
        await db.commit()

    async def set_error(self, scan_id: str, error: str) -> None:
        db = await self._get_conn()
        await db.execute(
            "UPDATE scans SET status = ?, error = ? WHERE scan_id = ?",
            (ScanStatus.FAILED.value, error, scan_id),
        )
        await db.commit()

    async def get(self, scan_id: str) -> dict | None:
        db = await self._get_conn()
        cursor = await db.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return dict(row)

    async def list_all(self, limit: int = 50, offset: int = 0) -> list[dict]:
        db = await self._get_conn()
        cursor = await db.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        rows = await cursor.fetchall()
        return [dict(r) for r in rows]

    async def count(self) -> int:
        db = await self._get_conn()
        cursor = await db.execute("SELECT COUNT(*) as cnt FROM scans")
        row = await cursor.fetchone()
        return row["cnt"] if row else 0

    async def delete(self, scan_id: str) -> bool:
        db = await self._get_conn()
        cursor = await db.execute(
            "DELETE FROM scans WHERE scan_id = ?", (scan_id,)
        )
        await db.commit()
        return cursor.rowcount > 0

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None


# Global store instance
scan_store = ScanStore()

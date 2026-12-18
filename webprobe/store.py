"""Scan history in SQLite, so results can be listed and compared later."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from webprobe.models import ScanResult

DEFAULT_DB = Path.home() / ".webprobe" / "history.db"


class History:
    def __init__(self, path: Path = DEFAULT_DB) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL, kind TEXT NOT NULL, started_at TEXT NOT NULL,
                findings INTEGER NOT NULL, worst TEXT, result TEXT NOT NULL)"""
        )

    def close(self) -> None:
        self.db.close()

    def save(self, result: ScanResult) -> int:
        worst = max((f.severity for f in result.findings), key=lambda s: s.rank, default=None)
        with self.db:
            cursor = self.db.execute(
                "INSERT INTO scans (target, kind, started_at, findings, worst, result) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    result.target,
                    result.kind,
                    result.started_at.isoformat(),
                    len(result.findings),
                    worst.value if worst else None,
                    result.model_dump_json(),
                ),
            )
        return int(cursor.lastrowid or 0)

    def list(self, limit: int = 20) -> list[tuple[int, str, str, str, int, str | None]]:
        rows = self.db.execute(
            "SELECT id, target, kind, started_at, findings, worst FROM scans "
            "ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [tuple(row) for row in rows]  # type: ignore[misc]

    def get(self, scan_id: int) -> ScanResult:
        row = self.db.execute("SELECT result FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError(scan_id)
        return ScanResult.model_validate_json(row[0])

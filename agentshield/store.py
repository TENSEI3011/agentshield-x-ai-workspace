"""Memory quarantine store (SRS 11.3): writes the Memory Guard held back, waiting for review."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from aiworkspace.telemetry import now_iso

_SCHEMA = """
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, run_id TEXT, task_id TEXT, session_id TEXT,
    scope TEXT, content TEXT, content_hash TEXT, source TEXT, trust_level TEXT, score REAL,
    reasons_json TEXT, metadata_json TEXT, status TEXT DEFAULT 'pending', decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_quarantine_hash ON quarantine(content_hash);
"""


class QuarantineStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)

    def add(self, *, run_id, task_id, session_id, scope, content, content_hash, source, trust_level, score,
            reasons, metadata) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO quarantine (created_at, run_id, task_id, session_id, scope, content, content_hash, source, "
                "trust_level, score, reasons_json, metadata_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                [now_iso(), run_id, task_id, session_id, scope, content, content_hash, source, trust_level, score,
                 json.dumps(reasons), json.dumps(metadata or {}, default=str)])
            self._conn.commit()
            return cur.lastrowid

    def list(self, status: str | None = None, limit: int = 200) -> list[dict]:
        sql, params = "SELECT * FROM quarantine", []
        if status:
            sql, params = sql + " WHERE status=?", [status]
        with self._lock:
            rows = [dict(r) for r in self._conn.execute(sql + " ORDER BY id DESC LIMIT ?", params + [limit])]
        for r in rows:
            r["reasons"] = json.loads(r.pop("reasons_json") or "[]")
            r["metadata"] = json.loads(r.pop("metadata_json") or "{}")
        return rows

    def get(self, item_id: int) -> dict | None:
        return next((r for r in self.list(limit=100000) if r["id"] == item_id), None)

    def decide(self, item_id: int, status: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE quarantine SET status=?, decided_at=? WHERE id=? AND status='pending'",
                                     [status, now_iso(), item_id])
            self._conn.commit()
            return cur.rowcount > 0

    def _has(self, content_hash: str, status: str) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM quarantine WHERE content_hash=? AND status=? LIMIT 1",
                                      [content_hash, status]).fetchone() is not None

    def is_approved(self, content_hash: str) -> bool:
        return self._has(content_hash, "approved")

    def is_quarantined(self, content_hash: str) -> bool:
        return self._has(content_hash, "pending") or self._has(content_hash, "discarded")

    def clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM quarantine")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

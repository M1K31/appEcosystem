"""Containment reverts that still have to reach their provider, kept across restarts."""
from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path


class RevertOutbox:
    """One row per approval whose latest revert is not known to be delivered."""

    def __init__(self, db_path: str | Path):
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS undelivered_reverts (
                    approval_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path, timeout=5.0)

    def add(self, approval_id: str) -> str:
        """Note a revert about to be sent. The returned token identifies this one."""
        token = uuid.uuid4().hex
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO undelivered_reverts (approval_id, token, created_at) VALUES (?, ?, ?)",
                (approval_id, token, time.time()),
            )
        return token

    def done(self, approval_id: str, token: str) -> bool:
        """Clear a delivered revert, unless a newer one was asked for in the meantime."""
        with self._lock, closing(self._connect()) as conn, conn:
            return (
                conn.execute(
                    "DELETE FROM undelivered_reverts WHERE approval_id = ? AND token = ?", (approval_id, token)
                ).rowcount
                == 1
            )

    def waiting(self) -> list[tuple[str, str]]:
        """(approval_id, token) of every undelivered revert, oldest first."""
        with self._lock, closing(self._connect()) as conn:
            return conn.execute(
                "SELECT approval_id, token FROM undelivered_reverts ORDER BY created_at"
            ).fetchall()

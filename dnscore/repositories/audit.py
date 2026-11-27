"""Audit trail of administrative actions (who changed what, and when)."""
from __future__ import annotations

import sqlite3

from ..db import rows_to_dicts

MAX_DETAIL = 500


def record(conn: sqlite3.Connection, username: str, action: str, detail: str = "", *, now: int) -> None:
    with conn:
        conn.execute(
            "INSERT INTO audit_log (ts, username, action, detail) VALUES (?, ?, ?, ?)",
            (now, username, action, detail[:MAX_DETAIL]),
        )


def recent(conn: sqlite3.Connection, limit: int = 25) -> list[dict]:
    return rows_to_dicts(
        conn.execute(
            "SELECT id, ts, username, action, detail FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        )
    )

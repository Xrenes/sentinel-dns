"""Writes to, prunes and searches the DNS query log."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass

from ..catalog import SEVERITIES
from ..db import rows_to_dicts

_INSERT = (
    "INSERT INTO query_log (ts, client_ip, domain, qtype, action, rcode, cached, response_ms, "
    "category, source, severity, confidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


@dataclass(frozen=True)
class ThreatFilter:
    since: int
    text: str = ""
    severity: str | None = None
    category: str | None = None
    source: str | None = None


_INSERT_FROM_LOG = (
    "INSERT INTO query_log (ts, client_ip, domain, qtype, action, rcode, cached, response_ms, "
    "category, source, severity, confidence, measured) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)"
)
_BLOCK_LOGGED = (
    "UPDATE query_log SET action = 'blocked', rcode = ?, category = ?, source = ?, severity = ?, confidence = ? "
    "WHERE id = (SELECT id FROM query_log WHERE client_ip = ? AND domain = ? AND qtype = ? AND action = 'allowed' "
    "AND measured = 0 AND ts BETWEEN ? AND ? ORDER BY id DESC LIMIT 1)"
)


def add_logged_query(conn: sqlite3.Connection, row: tuple) -> None:
    """A query read from BIND's log (no latency or cache data). Runs inside the caller's transaction."""
    conn.execute(_INSERT_FROM_LOG, row)


def block_logged_query(conn: sqlite3.Connection, *, client_ip: str, domain: str, qtype: str, since: int,
                       until: int, labels: tuple) -> bool:
    """Turn the newest matching allowed BIND query into a blocked one (an rpz rewrite). Inside a transaction.

    labels: (rcode, category, source, severity, confidence).
    """
    cursor = conn.execute(_BLOCK_LOGGED, (*labels, client_ip, domain, qtype, since, until))
    return cursor.rowcount == 1


def insert_rows(conn: sqlite3.Connection, rows: Iterable[tuple]) -> int:
    batch = list(rows)
    if batch:
        with conn:
            conn.executemany(_INSERT, batch)
    return len(batch)


def recent(conn: sqlite3.Connection, *, limit: int, blocked_only: bool = False, after_id: int = 0) -> list[dict]:
    """Newest queries first; with after_id only rows logged after it (dnsctl logs --follow)."""
    where = "id > ? AND action = 'blocked'" if blocked_only else "id > ?"
    rows = conn.execute(f"SELECT * FROM query_log WHERE {where} ORDER BY id DESC LIMIT ?", (after_id, limit))
    return rows_to_dicts(rows.fetchall())


def last_event_ts(conn: sqlite3.Connection) -> int | None:
    return conn.execute("SELECT MAX(ts) FROM query_log").fetchone()[0]


def prune(conn: sqlite3.Connection, before_ts: int) -> int:
    with conn:
        return conn.execute("DELETE FROM query_log WHERE ts < ?", (before_ts,)).rowcount


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(flt: ThreatFilter) -> tuple[str, list]:
    clauses = ["action = 'blocked'", "ts >= ?"]
    params: list = [flt.since]
    if flt.text:
        pattern = f"%{_escape_like(flt.text.lower())}%"
        clauses.append("(domain LIKE ? ESCAPE '\\' OR client_ip LIKE ? ESCAPE '\\')")
        params.extend([pattern, pattern])
    # Column names come from this fixed tuple; user values are always bound parameters.
    for column, value in (("severity", flt.severity), ("category", flt.category), ("source", flt.source)):
        if value:
            clauses.append(f"{column} = ?")
            params.append(value)
    return " AND ".join(clauses), params


def search_threats(conn: sqlite3.Connection, flt: ThreatFilter, *, page: int, per_page: int) -> tuple[list[dict], int]:
    where, params = _where(flt)
    total = conn.execute(f"SELECT COUNT(*) FROM query_log WHERE {where}", params).fetchone()[0]
    rows = conn.execute(
        "SELECT id, ts, client_ip, domain, qtype, category, source, severity, confidence "
        f"FROM query_log WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
        [*params, per_page, (page - 1) * per_page],
    )
    return rows_to_dicts(rows), total


def severity_counts(conn: sqlite3.Connection, since: int) -> dict[str, int]:
    found = {
        row["severity"]: row["n"]
        for row in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM query_log "
            "WHERE action = 'blocked' AND ts >= ? GROUP BY severity",
            (since,),
        )
    }
    return {severity: found.get(severity, 0) for severity in SEVERITIES}

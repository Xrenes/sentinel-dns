"""Server-side login sessions. The cookie carries a random token; only its SHA-256 is stored,
so a leaked database cannot be used to hijack sessions, and logout really ends a session."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3

ABSOLUTE_LIFETIME = 8 * 3600
IDLE_TIMEOUT = 2 * 3600
TOUCH_INTERVAL = 60


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create(conn: sqlite3.Connection, user_id: int, ip: str, now: int) -> str:
    token = secrets.token_urlsafe(32)
    with conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, last_seen_at, expires_at, ip) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (_digest(token), user_id, now, now, now + ABSOLUTE_LIFETIME, ip[:64]),
        )
    return token


def resolve(conn: sqlite3.Connection, token: str, now: int) -> int | None:
    """User id of a live session, or None when unknown, expired or idle for too long."""
    digest = _digest(token)
    row = conn.execute(
        "SELECT user_id, last_seen_at, expires_at FROM sessions WHERE token_hash = ?", (digest,)
    ).fetchone()
    if row is None:
        return None
    if now >= row["expires_at"] or now - row["last_seen_at"] > IDLE_TIMEOUT:
        revoke(conn, token)
        return None
    if now - row["last_seen_at"] >= TOUCH_INTERVAL:  # avoid a write on every 5 s dashboard poll
        with conn:
            conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (now, digest))
    return row["user_id"]


def revoke(conn: sqlite3.Connection, token: str) -> None:
    with conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_digest(token),))


def revoke_user(conn: sqlite3.Connection, user_id: int, keep_token: str | None = None) -> int:
    """End every session of a user except, optionally, the current one."""
    keep = _digest(keep_token) if keep_token else ""
    with conn:
        return conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?", (user_id, keep)
        ).rowcount


def prune(conn: sqlite3.Connection, now: int) -> int:
    with conn:
        return conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at < ?", (now, now - IDLE_TIMEOUT)
        ).rowcount

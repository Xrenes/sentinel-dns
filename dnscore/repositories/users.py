"""User accounts and login history."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from ..db import rows_to_dicts
from ..errors import NotFoundError, ValidationError

_COLUMNS = "id, username, role, created_at, last_login_at, must_change_password"


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    created_at: int
    last_login_at: int | None
    must_change_password: bool = False

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at,
            "last_login_at": self.last_login_at,
            "must_change_password": self.must_change_password,
        }


def _user(row: sqlite3.Row) -> User:
    return User(row["id"], row["username"], row["role"], row["created_at"], row["last_login_at"],
                bool(row["must_change_password"]))


def count_users(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def count_admins(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]


def get_by_id(conn: sqlite3.Connection, user_id: int) -> User | None:
    row = conn.execute(f"SELECT {_COLUMNS} FROM users WHERE id = ?", (user_id,)).fetchone()
    return _user(row) if row else None


def require(conn: sqlite3.Connection, user_id: int) -> User:
    user = get_by_id(conn, user_id)
    if user is None:
        raise NotFoundError(f"User {user_id} does not exist")
    return user


def get_credentials(conn: sqlite3.Connection, username: str) -> tuple[User, str] | None:
    row = conn.execute(
        f"SELECT {_COLUMNS}, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    return (_user(row), row["password_hash"]) if row else None


def list_users(conn: sqlite3.Connection) -> list[dict]:
    return [_user(row).to_dict() for row in conn.execute(f"SELECT {_COLUMNS} FROM users ORDER BY id")]


def create_user(conn: sqlite3.Connection, username: str, password_hash: str, role: str, now: int,
                *, must_change: bool = False) -> User:
    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at, must_change_password) "
                "VALUES (?, ?, ?, ?, ?)",
                (username, password_hash, role, now, int(must_change)),
            )
    except sqlite3.IntegrityError:
        raise ValidationError(f"User '{username}' already exists", "username") from None
    return require(conn, cursor.lastrowid)


def delete_user(conn: sqlite3.Connection, user_id: int) -> None:
    with conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def set_password(conn: sqlite3.Connection, user_id: int, password_hash: str) -> None:
    with conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))


def touch_login(conn: sqlite3.Connection, user_id: int, now: int) -> None:
    with conn:
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))


def clear_must_change(conn: sqlite3.Connection, user_id: int) -> None:
    with conn:
        conn.execute("UPDATE users SET must_change_password = 0 WHERE id = ?", (user_id,))


def prune_logins(conn: sqlite3.Connection, before_ts: int) -> int:
    with conn:
        return conn.execute("DELETE FROM login_events WHERE ts < ?", (before_ts,)).rowcount


def record_login(conn: sqlite3.Connection, username: str, ip: str, success: bool, now: int) -> None:
    with conn:
        conn.execute(
            "INSERT INTO login_events (ts, username, ip, success) VALUES (?, ?, ?, ?)",
            (now, username[:64], ip, int(success)),
        )


def recent_logins(conn: sqlite3.Connection, limit: int = 25) -> list[dict]:
    rows = rows_to_dicts(
        conn.execute(
            "SELECT id, ts, username, ip, success FROM login_events ORDER BY id DESC LIMIT ?", (limit,)
        )
    )
    return [{**row, "success": bool(row["success"])} for row in rows]

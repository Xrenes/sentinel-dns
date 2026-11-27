"""Server-side sessions: revocation on logout / password change, expiry, hashing and migration."""
import sqlite3

from conftest import ADMIN_PASSWORD, login

from dnscore import db
from dnscore.repositories import sessions

COOKIE = "sentinel_session"


def admin_id(conn) -> int:
    return conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()[0]


def stolen_copy(app, victim):
    cookie = victim.raw.get_cookie(COOKIE)
    thief = app.test_client()
    thief.set_cookie(COOKIE, cookie.value)
    return thief


def test_copied_cookie_dies_after_logout(app, admin):
    thief = stolen_copy(app, admin)
    assert thief.get("/api/status").status_code == 200
    assert admin.post("/logout").status_code == 302
    assert thief.get("/api/status").status_code == 401


def test_password_change_revokes_other_sessions(app, admin):
    other = app.test_client()
    assert login(other, "admin", ADMIN_PASSWORD).status_code == 302
    changed = admin.post("/api/account/password",
                         json={"current_password": ADMIN_PASSWORD, "new_password": "brand-new-pass"})
    assert changed.status_code == 200
    assert other.get("/api/status").status_code == 401
    assert admin.get("/api/status").status_code == 200


def test_sessions_expire_and_idle_out(conn):
    user_id, now = admin_id(conn), 1_000_000
    token = sessions.create(conn, user_id, "127.0.0.1", now)
    assert sessions.resolve(conn, token, now + 60) == user_id
    assert sessions.resolve(conn, token, now + sessions.ABSOLUTE_LIFETIME) is None
    idle = sessions.create(conn, user_id, "127.0.0.1", now)
    assert sessions.resolve(conn, idle, now + sessions.IDLE_TIMEOUT + 1) is None
    assert sessions.resolve(conn, "not-a-real-token", now) is None


def test_activity_keeps_a_session_alive(conn):
    user_id, now = admin_id(conn), 1_000_000
    token = sessions.create(conn, user_id, "127.0.0.1", now)
    step = sessions.IDLE_TIMEOUT - 60
    assert sessions.resolve(conn, token, now + step) == user_id
    assert sessions.resolve(conn, token, now + 2 * step) == user_id


def test_tokens_are_stored_hashed(conn):
    token = sessions.create(conn, admin_id(conn), "127.0.0.1", 1_000)
    stored = [row[0] for row in conn.execute("SELECT token_hash FROM sessions")]
    assert token not in stored
    assert all(len(value) == 64 for value in stored)


def test_revoke_user_keeps_the_current_session(conn):
    user_id = admin_id(conn)
    keep = sessions.create(conn, user_id, "127.0.0.1", 1_000)
    drop = sessions.create(conn, user_id, "127.0.0.1", 1_000)
    assert sessions.revoke_user(conn, user_id, keep_token=keep) == 1
    assert sessions.resolve(conn, keep, 1_100) == user_id
    assert sessions.resolve(conn, drop, 1_100) is None


def test_prune_removes_expired_sessions(conn):
    sessions.create(conn, admin_id(conn), "127.0.0.1", 1_000)
    assert sessions.prune(conn, 1_000 + sessions.ABSOLUTE_LIFETIME) == 1
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_deleting_a_user_removes_their_sessions(app, admin, conn):
    created = admin.post("/api/users", json={"username": "temp-user", "password": "temporary-pass-1", "role": "viewer"})
    user = created.get_json()["data"]
    assert login(app.test_client(), "temp-user", "temporary-pass-1").status_code == 302
    assert admin.delete(f"/api/users/{user['id']}").status_code == 200
    remaining = conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id = ?", (user["id"],)).fetchone()[0]
    assert remaining == 0


def test_migration_adds_must_change_column(tmp_path):
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    raw.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, "
        "password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL, last_login_at INTEGER)"
    )
    raw.commit()
    raw.close()
    conn = db.connect(path)
    db.init_schema(conn)
    db.init_schema(conn)  # idempotent
    columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    conn.close()
    assert "must_change_password" in columns

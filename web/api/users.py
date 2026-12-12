"""User accounts, password changes and the activity (login + audit) log."""
from __future__ import annotations

import logging

from dnscore.errors import ValidationError
from dnscore.passwords import INITIAL_PASSWORD_FILE, hash_password, verify_password
from dnscore.repositories import audit, sessions, users
from dnscore.repositories.users import User
from dnscore.timeutil import now_ts
from dnscore.validators import validate_choice, validate_password, validate_username

from ..auth import admin_required, login_required, require_user, session_token
from ..security import RateLimited
from ..state import app_state, get_db
from . import bp
from .common import json_body, ok

logger = logging.getLogger(__name__)
ROLES = ("admin", "viewer")


@bp.get("/users")
@login_required
def list_users():
    me = require_user()
    accounts = users.list_users(get_db()) if me.is_admin else [me.to_dict()]
    return ok({"users": accounts, "me": me.to_dict()})


@bp.post("/users")
@admin_required
def create_user():
    conn, now = get_db(), now_ts()
    data = json_body()
    username = validate_username(data.get("username"))
    password = validate_password(data.get("password"), username=username)
    role = validate_choice(data.get("role"), ROLES, "role", "Role")
    created = users.create_user(conn, username, hash_password(password), role, now)
    audit.record(conn, require_user().username, "user.create", f"{username} ({role})", now=now)
    return ok(created.to_dict(), status=201)


@bp.delete("/users/<id:user_id>")
@admin_required
def delete_user(user_id: int):
    conn, now = get_db(), now_ts()
    actor = require_user()
    target = users.require(conn, user_id)
    if target.id == actor.id:
        raise ValidationError("You cannot delete your own account")
    if target.is_admin and users.count_admins(conn) <= 1:
        raise ValidationError("At least one administrator must remain")
    users.delete_user(conn, user_id)  # sessions are removed by ON DELETE CASCADE
    audit.record(conn, actor.username, "user.delete", target.username, now=now)
    return ok({"deleted": user_id})


def _retire_initial_password_file() -> None:
    """The generated first-run credentials file is useless (and risky) once the password changed."""
    path = app_state().config.db_path.parent / INITIAL_PASSWORD_FILE
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.exception("Could not delete %s - remove it manually", path)


def _verify_current(user: User, current: object) -> None:
    credentials = users.get_credentials(get_db(), user.username)
    if credentials is None or not isinstance(current, str) or not verify_password(credentials[1], current):
        raise ValidationError("Current password is incorrect", "current_password")


@bp.post("/account/password")
@login_required
def change_password():
    conn, now = get_db(), now_ts()
    user = require_user()
    limiter, key = app_state().limiters.password_change, f"user:{user.id}"
    wait = limiter.hit(key)
    if wait:
        raise RateLimited(wait, "Too many password attempts - try again later")
    data = json_body()
    _verify_current(user, data.get("current_password"))
    new_password = validate_password(data.get("new_password"), "new_password", username=user.username)
    if new_password == data.get("current_password"):
        raise ValidationError("Choose a password that differs from the current one", "new_password")
    users.set_password(conn, user.id, hash_password(new_password))
    limiter.reset(key)
    sessions.revoke_user(conn, user.id, keep_token=session_token())  # sign out every other device
    if user.must_change_password:
        users.clear_must_change(conn, user.id)
    if user.must_change_password or user.username == "admin":
        _retire_initial_password_file()  # the generated first password stops being valid once admin changes it
    audit.record(conn, user.username, "user.password", "changed own password", now=now)
    return ok({"changed": True})


@bp.get("/activity")
@admin_required
def activity():
    conn = get_db()
    return ok({"logins": users.recent_logins(conn), "audit": audit.recent(conn)})

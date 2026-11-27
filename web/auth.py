"""Login / logout, server-side sessions and the access-control decorators."""
from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from functools import wraps
from urllib.parse import urlencode, urlsplit

from flask import Blueprint, g, jsonify, redirect, render_template, request, session, url_for

from dnscore.passwords import HashingBusy, verify_password
from dnscore.repositories import audit, sessions, users
from dnscore.repositories.users import User
from dnscore.timeutil import now_ts

from .security import SAFE_METHODS, rotate_csrf_token
from .state import app_state, get_db

logger = logging.getLogger(__name__)
bp = Blueprint("auth", __name__)
SESSION_TOKEN = "sid"
MAX_USERNAME = 64
# The only state-changing endpoint allowed while the generated first-run password is unchanged.
MUST_CHANGE_ALLOWED = frozenset({"api.change_password"})


def session_token() -> str | None:
    token = session.get(SESSION_TOKEN)
    return token if isinstance(token, str) and token else None


def current_user() -> User | None:
    if "user" not in g:
        token = session_token()
        user_id = sessions.resolve(get_db(), token, now_ts()) if token else None
        g.user = users.get_by_id(get_db(), user_id) if user_id is not None else None
    return g.user


def require_user() -> User:
    user = current_user()
    if user is None:
        raise RuntimeError("require_user() used outside an authenticated request")
    return user


def _json_error(message: str, status: int):
    return jsonify({"success": False, "data": None, "error": message}), status


def _unauthorized():
    if request.path.startswith("/api/"):
        return _json_error("Authentication required", 401)
    return redirect(f"{url_for('auth.login')}?{urlencode({'next': request.path}, safe='/')}")


def _must_change_block(user: User):
    """Until the initial password is changed only reads and the password change itself are allowed."""
    if not user.must_change_password or request.method in SAFE_METHODS:
        return None
    if request.endpoint in MUST_CHANGE_ALLOWED:
        return None
    return _json_error("Change the initial password first", 403)


def login_required(view: Callable) -> Callable:
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            return _unauthorized()
        return _must_change_block(user) or view(*args, **kwargs)

    return wrapper


def admin_required(view: Callable) -> Callable:
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            return _unauthorized()
        if not user.is_admin:
            logger.warning("Forbidden: %s %r by %s from %s", request.method, request.path,
                           user.username, request.remote_addr)
            return _json_error("Administrator role required", 403)
        return _must_change_block(user) or view(*args, **kwargs)

    return wrapper


def _safe_next(target: str | None) -> str:
    """Only allow local absolute paths, so ?next= cannot redirect to another site."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    parts = urlsplit(target)
    return "/" if parts.scheme or parts.netloc else target


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _login_page(error: str | None, username: str, status: int = 200):
    return render_template("login.html", error=error, username=username), status


def _reserve_attempt(ip: str, username: str) -> int:
    """Count the attempt BEFORE the expensive hash, so parallel guesses cannot exceed the limits."""
    limiters = app_state().limiters
    pair = f"{ip}|{username}"
    wait = limiters.login_pair.hit(pair)
    if wait:
        return wait
    wait = limiters.login_ip.hit(ip)
    if wait:
        limiters.login_pair.release(pair)
    return wait


def _release_attempt(ip: str, username: str) -> None:
    limiters = app_state().limiters
    limiters.login_pair.release(f"{ip}|{username}")
    limiters.login_ip.release(ip)


def _authenticate(conn: sqlite3.Connection, username: str, password: str) -> User | None:
    found = users.get_credentials(conn, username) if username else None
    return found[0] if verify_password(found[1] if found else None, password) else None


def _start_session(conn: sqlite3.Connection, user: User, ip: str, now: int) -> None:
    limiters = app_state().limiters
    limiters.login_pair.reset(f"{ip}|{user.username}")
    limiters.login_ip.release(ip)
    previous = session_token()
    if previous:  # signing in again (or as someone else) ends the old server-side session
        sessions.revoke(conn, previous)
    session.clear()  # new session on login prevents session fixation
    session.permanent = True
    session[SESSION_TOKEN] = sessions.create(conn, user.id, ip, now)
    rotate_csrf_token()
    users.record_login(conn, user.username, ip, True, now)
    users.touch_login(conn, user.id, now)


def _record_failure(conn: sqlite3.Connection, username: str, ip: str, now: int) -> None:
    users.record_login(conn, username or "-", ip, False, now)
    if app_state().limiters.login_pair.remaining(f"{ip}|{username}") == 0:
        audit.record(conn, username or "-", "auth.lockout", f"ip {ip}", now=now)


@bp.get("/login")
def login():
    if current_user() is not None:
        return redirect(_safe_next(request.args.get("next")))
    return _login_page(None, "")


@bp.post("/login")
def login_submit():
    username = (request.form.get("username") or "").strip().lower()[:MAX_USERNAME]
    password = request.form.get("password") or ""
    ip = _client_ip()
    wait = _reserve_attempt(ip, username)
    if wait:
        logger.warning("Login throttled for %r from %s (retry in %ss)", username, ip, wait)
        return _login_page(f"Too many failed attempts. Try again in {wait} seconds.", username, 429)
    conn, now = get_db(), now_ts()
    try:
        user = _authenticate(conn, username, password)
    except HashingBusy as busy:
        _release_attempt(ip, username)  # the password was never checked, so it must not count
        return _login_page(str(busy), username, 503)
    if user is None:
        _record_failure(conn, username, ip, now)
        return _login_page("Invalid username or password", username, 401)
    _start_session(conn, user, ip, now)
    return redirect(_safe_next(request.args.get("next")))


@bp.post("/logout")
def logout():
    user = current_user()
    token = session_token()
    if token:
        sessions.revoke(get_db(), token)
    if user is not None:
        audit.record(get_db(), user.username, "auth.logout", "", now=now_ts())
    session.clear()
    return redirect(url_for("auth.login"))

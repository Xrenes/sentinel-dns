"""CSRF protection, HTTP security headers and rate limiting."""
from __future__ import annotations

import hmac
import logging
import secrets
import threading
import time
from dataclasses import dataclass

from flask import Flask, Response, current_app, jsonify, request, session

logger = logging.getLogger(__name__)

CSRF_KEY = "_csrf"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSP = "; ".join((
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "style-src-attr 'unsafe-inline'",  # style="--cat:#..." attributes; <style> elements stay blocked
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
))
HSTS = "max-age=31536000"


def csrf_token() -> str:
    token = session.get(CSRF_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_KEY] = token
    return token


def rotate_csrf_token() -> str:
    token = secrets.token_urlsafe(32)
    session[CSRF_KEY] = token
    return token


def _tokens_match(sent: object, expected: object) -> bool:
    if not isinstance(sent, str) or not isinstance(expected, str) or not sent or not expected:
        return False
    # Compare bytes: compare_digest raises TypeError for non-ASCII str input.
    return hmac.compare_digest(sent.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def check_csrf():
    """Reject state-changing requests that lack the session's CSRF token."""
    if request.method in SAFE_METHODS:
        return None
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if _tokens_match(sent, session.get(CSRF_KEY)):
        return None
    # %r escapes CR/LF, so a crafted path cannot forge extra log lines
    logger.warning("CSRF check failed: %s %r from %s", request.method, request.path, request.remote_addr)
    message = "CSRF token missing or invalid - reload the page and try again"
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "data": None, "error": message}), 400
    return message, 400


def add_security_headers(response: Response) -> Response:
    headers = response.headers
    headers.setdefault("Content-Security-Policy", CSP)
    headers["X-Frame-Options"] = "DENY"
    headers["X-Content-Type-Options"] = "nosniff"
    headers["Referrer-Policy"] = "same-origin"
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.path.startswith("/static/"):
        headers["Cache-Control"] = "no-store"  # authenticated pages and API data
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        headers["Strict-Transport-Security"] = HSTS
    return response


class RateLimited(Exception):
    """Raised by endpoints that exceeded a RateLimiter; mapped to HTTP 429 with Retry-After."""

    def __init__(self, retry_after: int, message: str = "Too many requests - slow down and try again later") -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


class RateLimiter:
    """Thread-safe sliding-window limiter.

    hit() checks AND records an attempt under one lock, so parallel requests cannot all
    pass the check before any of them is counted.
    """

    MAX_KEYS = 10_000

    def __init__(self, limit: int, window: int) -> None:
        self.limit = limit
        self.window = window
        self._events: dict[str, tuple[float, ...]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> tuple[float, ...]:
        return tuple(t for t in self._events.get(key, ()) if now - t < self.window)

    def _evict(self, now: float) -> None:
        if len(self._events) > self.MAX_KEYS:
            self._events = {k: v for k, v in self._events.items() if v and now - v[-1] < self.window}

    def hit(self, key: str, now: float | None = None) -> int:
        """Record an attempt. Returns 0 if allowed, else the seconds until the next allowed attempt."""
        current = time.time() if now is None else now
        with self._lock:
            self._evict(current)
            recent = self._recent(key, current)
            if len(recent) >= self.limit:
                self._events[key] = recent
                return max(1, int(recent[0] + self.window - current + 0.999))
            self._events[key] = recent + (current,)
            return 0

    def remaining(self, key: str, now: float | None = None) -> int:
        current = time.time() if now is None else now
        with self._lock:
            return max(0, self.limit - len(self._recent(key, current)))

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)

    def release(self, key: str) -> None:
        """Forget the most recent attempt (e.g. a successful login should not count against an IP)."""
        with self._lock:
            events = self._events.get(key, ())
            if events:
                self._events[key] = events[:-1]


@dataclass(frozen=True)
class Limiters:
    login_pair: RateLimiter
    login_ip: RateLimiter
    password_change: RateLimiter
    query: RateLimiter

    @classmethod
    def default(cls) -> Limiters:
        return cls(
            login_pair=RateLimiter(5, 300),
            login_ip=RateLimiter(30, 300),
            password_change=RateLimiter(5, 900),
            query=RateLimiter(60, 60),
        )


def init_app(app: Flask) -> None:
    app.before_request(check_csrf)
    app.after_request(add_security_headers)
    app.jinja_env.globals["csrf_token"] = csrf_token

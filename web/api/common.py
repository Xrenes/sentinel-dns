"""JSON envelope helpers, request parsing and error mapping shared by the API modules."""
from __future__ import annotations

import logging
from typing import Any

from flask import jsonify, request
from werkzeug.routing import IntegerConverter

from dnscore.bind.ops import BindError
from dnscore.errors import NotFoundError, ValidationError
from dnscore.passwords import HashingBusy
from dnscore.services.changes import ChangeContext
from dnscore.timeutil import now_ts
from dnscore.validators import validate_int

from ..auth import require_user
from ..security import RateLimited
from ..state import app_state, bind_sync, get_db

logger = logging.getLogger(__name__)


def ok(data: Any = None, *, meta: dict | None = None, status: int = 200):
    body: dict[str, Any] = {"success": True, "data": data, "error": None}
    if meta is not None:
        body["meta"] = meta
    return jsonify(body), status


def fail(message: str, status: int, *, details: dict | None = None):
    body: dict[str, Any] = {"success": False, "data": None, "error": message}
    if details:
        body["details"] = details
    return jsonify(body), status


class RowIdConverter(IntegerConverter):
    """`<id:...>` URL segments. Up to 18 digits always fits SQLite's 64-bit INTEGER; anything else
    never matches the route (a 404) instead of reaching SQLite and failing with an OverflowError."""

    regex = r"[1-9][0-9]{0,17}"


def json_body() -> dict:
    try:
        data = request.get_json(silent=True)
    except RecursionError:  # e.g. tens of thousands of nested "[" - deeper than the parser allows
        raise ValidationError("Request body is nested too deeply") from None
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object")
    return data


def query_int(name: str, default: int, low: int, high: int) -> int:
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    return validate_int(raw, name, low, high, name.replace("_", " ").capitalize())


def change_context() -> ChangeContext:
    """Who changes what, and when - for every mutating endpoint (bind mode adds the BIND publisher)."""
    return ChangeContext(conn=get_db(), cfg=app_state().config, actor=require_user().username, now=now_ts(),
                         bind=bind_sync())


def handle_validation(error: ValidationError):
    details = {error.field: str(error)} if error.field else None
    return fail(str(error), 422, details=details)


def handle_not_found(error: NotFoundError):
    return fail(str(error) or "Not found", 404)


def handle_rate_limited(error: RateLimited):
    response, status = fail(str(error), 429)
    response.headers["Retry-After"] = str(error.retry_after)
    return response, status


def handle_busy(error: HashingBusy):
    return fail(str(error), 503)


def handle_bind_error(error: BindError):
    """A file BIND rejects is the request's fault (422); a failed reload means saved but not live yet (502)."""
    # %r keeps CR/LF from the tool's output out of the log as real line breaks
    logger.warning("BIND change failed at %s: %s %r: %r", error.stage, request.method, request.path, str(error))
    return fail(str(error), 422 if error.stage == "check" else 502)

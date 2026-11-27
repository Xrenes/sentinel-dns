"""JSON API blueprint; every route lives under /api."""
from __future__ import annotations

from flask import Blueprint, Flask

from dnscore.bind.ops import BindError
from dnscore.errors import NotFoundError, ValidationError
from dnscore.passwords import HashingBusy

from ..security import RateLimited
from .common import (
    RowIdConverter, handle_bind_error, handle_busy, handle_not_found, handle_rate_limited, handle_validation,
)

bp = Blueprint("api", __name__, url_prefix="/api")
bp.register_error_handler(BindError, handle_bind_error)
bp.register_error_handler(ValidationError, handle_validation)
bp.register_error_handler(NotFoundError, handle_not_found)
bp.register_error_handler(RateLimited, handle_rate_limited)
bp.register_error_handler(HashingBusy, handle_busy)

# Importing the modules registers their routes on `bp`.
from . import dashboard, policies, records, system, users  # noqa: E402,F401


def register(app: Flask) -> None:
    app.url_map.converters["id"] = RowIdConverter  # must exist before the blueprint's <id:...> rules bind
    app.register_blueprint(bp)

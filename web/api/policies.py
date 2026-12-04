"""Blocklist categories, custom rules and feed sync; changes go through
dnscore.services.changes."""
from __future__ import annotations

import random

from flask import request

from dnscore.catalog import CATEGORY_BY_KEY, SERVICES
from dnscore.errors import NotFoundError
from dnscore.repositories import policies
from dnscore.services import changes
from dnscore.validators import validate_bool

from ..auth import admin_required, login_required
from ..state import get_db
from . import bp
from .common import change_context, json_body, ok


@bp.get("/policies")
@login_required
def overview():
    conn = get_db()
    return ok({"categories": policies.list_categories(conn), "rules": policies.list_rules(conn),
               "device_rules": policies.list_device_rules(conn),
               "services": [{"key": sv.key, "name": sv.name, "category": sv.category, "domains": list(sv.domains)}
                            for sv in SERVICES]})


@bp.patch("/policies/categories/<key>")
@admin_required
def toggle_category(key: str):
    enabled = validate_bool(json_body(), "enabled", "Enabled")
    return ok(changes.set_category(change_context(), key, enabled))


@bp.get("/policies/categories/<key>/domains")
@login_required
def category_domains(key: str):
    if key not in CATEGORY_BY_KEY:
        raise NotFoundError(f"Unknown category {key!r}")
    search = (request.args.get("q") or "").strip().lower()[:253]
    try:
        offset = max(0, int(request.args.get("offset", 0)))
        limit = min(500, max(1, int(request.args.get("limit", 100))))
    except ValueError:
        offset, limit = 0, 100
    return ok(policies.category_domains(get_db(), key, search=search, limit=limit, offset=offset))


@bp.post("/policies/sync")
@admin_required
def sync_feeds():
    return ok(changes.sync_feeds(change_context(), random.Random()))


@bp.post("/policies/rules")
@admin_required
def create_rule():
    return ok(changes.create_rule(change_context(), json_body()), status=201)


@bp.delete("/policies/rules/<id:rule_id>")
@admin_required
def delete_rule(rule_id: int):
    return ok(changes.delete_rule(change_context(), rule_id))


@bp.post("/policies/device-rules")
@admin_required
def create_device_rule():
    return ok(changes.create_device_rule(change_context(), json_body()), status=201)


@bp.post("/policies/services")
@admin_required
def apply_service():
    return ok(changes.apply_service(change_context(), json_body()), status=201)


@bp.post("/policies/services/remove")
@admin_required
def remove_service():
    return ok(changes.remove_service(change_context(), json_body()))


@bp.delete("/policies/device-rules/<id:rule_id>")
@admin_required
def delete_device_rule(rule_id: int):
    return ok(changes.delete_device_rule(change_context(), rule_id))


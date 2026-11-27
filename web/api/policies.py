"""Blocklist categories, custom rules, ML detector settings and feed sync; changes go through
dnscore.services.changes."""
from __future__ import annotations

import random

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
               "device_rules": policies.list_device_rules(conn), "ml": changes.ml_view(conn)})


@bp.patch("/policies/categories/<key>")
@admin_required
def toggle_category(key: str):
    enabled = validate_bool(json_body(), "enabled", "Enabled")
    return ok(changes.set_category(change_context(), key, enabled))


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


@bp.delete("/policies/device-rules/<id:rule_id>")
@admin_required
def delete_device_rule(rule_id: int):
    return ok(changes.delete_device_rule(change_context(), rule_id))


@bp.put("/policies/ml")
@admin_required
def update_ml():
    return ok(changes.update_ml(change_context(), json_body()))

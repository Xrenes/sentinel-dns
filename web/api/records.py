"""Zone and resource-record endpoints; changes go through dnscore.services.changes."""
from __future__ import annotations

from dnscore.bind import dnssec
from dnscore.repositories import records
from dnscore.services import changes

from ..auth import admin_required, login_required
from ..state import app_state, get_db
from . import bp
from .common import change_context, json_body, ok


def _zone_views(listed: list[dict]) -> list[dict]:
    """bind mode: the signing state comes from named itself; Sentinel only signs the forward zone."""
    cfg = app_state().config
    if cfg.mode == "demo":
        return listed
    signed = dnssec.cached_state(cfg.bind, cfg.zone)["enabled"]  # None when named does not answer
    return [{**zone, "dnssec_enabled": signed if zone["name"] == cfg.zone else False} for zone in listed]


@bp.get("/zones")
@login_required
def zones():
    return ok(_zone_views(records.list_zones(get_db())))


@bp.get("/zones/<zone>/records")
@login_required
def zone_records(zone: str):
    conn = get_db()
    records.require_zone(conn, zone)
    return ok(records.list_records(conn, zone))


@bp.get("/zones/<zone>/zonefile")
@login_required
def zone_file(zone: str):
    return ok({"zone": zone, "text": records.zone_file(get_db(), zone, app_state().config.zone)})


@bp.post("/zones/<zone>/records")
@admin_required
def create_record(zone: str):
    return ok(changes.create_record(change_context(), zone, json_body()), status=201)


@bp.put("/records/<id:record_id>")
@admin_required
def update_record(record_id: int):
    return ok(changes.update_record(change_context(), record_id, json_body()))


@bp.delete("/records/<id:record_id>")
@admin_required
def delete_record(record_id: int):
    return ok(changes.delete_record(change_context(), record_id))

"""Every change to records, rules, categories and settings - shared by the dashboard API and dnsctl.

In bind mode each change is also published to BIND and validated first (dnscore.bind.sync,
docs/BIND_INTEGRATION.md); in demo mode only the database changes.
"""
from __future__ import annotations

import random
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Protocol

from .. import feeds
from ..bind import dnssec
from ..bind.ops import BindError
from ..catalog import CATEGORY_BY_KEY
from ..config import Config
from ..errors import ValidationError
from ..ml import MODEL_NAME
from ..repositories import audit, policies, records, settings
from ..validators import (
    RecordInput, normalize_domain, validate_bool, validate_choice, validate_cidr, validate_int, validate_ip,
    validate_record,
)
from ..zonefile import ZoneMeta, render_zone
from .bootstrap import DNSSEC_VALIDITY

ML_MIN, ML_MAX = 0.5, 0.99
MAX_NOTE = 200
MAX_LIST_ITEMS = 10
SETTINGS_KEYS = ("forwarders", "acl", "retention_days", "rrl_rps", "anonymize_clients")


class Publisher(Protocol):
    """What the services need from BIND: dnscore.bind.sync.BindSync (or a fake in tests)."""

    def check_zone_text(self, zone: str, text: str) -> None: ...

    def publish_zone(self, conn: sqlite3.Connection, cfg: Config, zone: str) -> bool: ...

    def publish_rpz(self, conn: sqlite3.Connection, cfg: Config, *, now: int, force: bool = False) -> int: ...

    def publish_config(self, conn: sqlite3.Connection, cfg: Config) -> bool: ...

    def publish_devices(self, conn: sqlite3.Connection, cfg: Config, *, now: int) -> int: ...

    def sign(self, zone: str) -> None: ...


@dataclass(frozen=True)
class ChangeContext:
    conn: sqlite3.Connection
    cfg: Config
    actor: str  # dashboard username, or "cli:<os user>"
    now: int
    bind: Publisher | None = None  # None in demo mode


def _audit(ctx: ChangeContext, action: str, detail: str) -> None:
    audit.record(ctx.conn, ctx.actor, action, detail, now=ctx.now)


# --- records --------------------------------------------------------------------------------------

def describe_record(record: Mapping) -> str:
    return f"{record['type']} {record['name']} @ {record['zone']} -> {record['value']}"


def zone_summary(conn: sqlite3.Connection, name: str) -> dict | None:
    return next((zone for zone in records.list_zones(conn) if zone["name"] == name), None)


def _as_row(zone: str, rec: RecordInput) -> dict:
    return {"zone": zone, "name": rec.name, "type": rec.type, "value": rec.value, "ttl": rec.ttl,
            "priority": rec.priority}


def _preflight(ctx: ChangeContext, zone: str, edit: Callable[[list[dict]], list[dict]]) -> None:
    """bind mode: render the zone with the pending change and let named-checkzone judge it before committing."""
    if ctx.bind is None:
        return
    meta = ZoneMeta.for_zone(zone, records.require_zone(ctx.conn, zone)["serial"], ctx.cfg.zone)
    ctx.bind.check_zone_text(zone, render_zone(meta, edit(records.list_records(ctx.conn, zone))))


def _publish_zone(ctx: ChangeContext, zone: str) -> None:
    if ctx.bind is not None:
        ctx.bind.publish_zone(ctx.conn, ctx.cfg, zone)


def _validated(ctx: ChangeContext, zone: str, payload: Mapping, exclude_id: int | None) -> RecordInput:
    rec = validate_record(zone, records.require_zone(ctx.conn, zone)["kind"], payload)
    records.check_conflicts(ctx.conn, zone, rec, exclude_id)  # friendlier messages than named-checkzone's
    return rec


def create_record(ctx: ChangeContext, zone: str, payload: Mapping) -> dict:
    rec = _validated(ctx, zone, payload, None)
    _preflight(ctx, zone, lambda rows: [*rows, _as_row(zone, rec)])
    created = records.create_record(ctx.conn, zone, rec, ctx.now)
    _audit(ctx, "record.create", describe_record(created))
    _publish_zone(ctx, zone)
    return {"record": created, "zone": zone_summary(ctx.conn, zone)}


def update_record(ctx: ChangeContext, record_id: int, payload: Mapping) -> dict:
    zone = records.require_record(ctx.conn, record_id)["zone"]
    rec = _validated(ctx, zone, payload, record_id)
    _preflight(ctx, zone, lambda rows: [_as_row(zone, rec) if row["id"] == record_id else row for row in rows])
    updated = records.update_record(ctx.conn, record_id, zone, rec, ctx.now)
    _audit(ctx, "record.update", describe_record(updated))
    _publish_zone(ctx, zone)
    return {"record": updated, "zone": zone_summary(ctx.conn, zone)}


def delete_record(ctx: ChangeContext, record_id: int) -> dict:
    zone = records.require_record(ctx.conn, record_id)["zone"]
    _preflight(ctx, zone, lambda rows: [row for row in rows if row["id"] != record_id])
    removed = records.delete_record(ctx.conn, record_id, ctx.now)
    _audit(ctx, "record.delete", describe_record(removed))
    _publish_zone(ctx, zone)
    return {"deleted": record_id, "zone": zone_summary(ctx.conn, zone)}


# --- firewall policy ------------------------------------------------------------------------------

def _publish_rpz(ctx: ChangeContext, *, force: bool = False) -> None:
    if ctx.bind is not None:
        ctx.bind.publish_rpz(ctx.conn, ctx.cfg, now=ctx.now, force=force)


def category_view(conn: sqlite3.Connection, key: str) -> dict:
    return next(c for c in policies.list_categories(conn) if c["key"] == key)


def ml_view(conn: sqlite3.Connection) -> dict:
    return {"threshold": float(settings.get(conn, "ml_threshold")), "auto_block": category_view(conn, "ml")["enabled"],
            "model": MODEL_NAME}


def create_rule(ctx: ChangeContext, payload: Mapping) -> dict:
    domain = normalize_domain(payload.get("domain"))
    action = validate_choice(payload.get("action"), ("block", "allow"), "action", "Action")
    category = validate_choice(payload.get("category") or "other", CATEGORY_BY_KEY, "category", "Category")
    note = " ".join(str(payload.get("note") or "").split())[:MAX_NOTE]
    replace = payload.get("replace") is True  # e.g. "Unblock" turning an exact block rule into an allow rule
    rule = policies.create_rule(ctx.conn, domain=domain, action=action, category=category, note=note,
                                username=ctx.actor, now=ctx.now, replace=replace)
    _audit(ctx, "rule.replace" if replace else "rule.create", f"{action} {domain}")
    _publish_rpz(ctx)
    return rule


def delete_rule(ctx: ChangeContext, rule_id: int) -> dict:
    rule = policies.delete_rule(ctx.conn, rule_id)
    _audit(ctx, "rule.delete", f"{rule['action']} {rule['domain']}")
    _publish_rpz(ctx)
    return {"deleted": rule_id}


def _device(value: object) -> str:
    """A device's address or subnet as a normalised CIDR; a rule for "everyone" belongs in the normal rules."""
    if not str(value or "").strip():
        raise ValidationError("Enter the device's IP address (e.g. 192.168.56.50)", "client")
    client = validate_cidr(value, "client")
    if client.endswith("/0"):
        raise ValidationError("A device rule needs one device or subnet, not every address", "client")
    return client


def create_device_rule(ctx: ChangeContext, payload: Mapping) -> dict:
    client = _device(payload.get("client"))
    domain = normalize_domain(payload.get("domain"))
    category = validate_choice(payload.get("category") or "other", CATEGORY_BY_KEY, "category", "Category")
    note = " ".join(str(payload.get("note") or "").split())[:MAX_NOTE]
    rule = policies.create_device_rule(ctx.conn, client=client, domain=domain, category=category, note=note,
                                       username=ctx.actor, now=ctx.now)
    _audit(ctx, "device_rule.create", f"block {domain} for {client}")
    if ctx.bind is not None:
        ctx.bind.publish_devices(ctx.conn, ctx.cfg, now=ctx.now)
    return rule


def delete_device_rule(ctx: ChangeContext, rule_id: int) -> dict:
    rule = policies.delete_device_rule(ctx.conn, rule_id)
    _audit(ctx, "device_rule.delete", f"block {rule['domain']} for {rule['client']}")
    if ctx.bind is not None:
        ctx.bind.publish_devices(ctx.conn, ctx.cfg, now=ctx.now)
    return {"deleted": rule_id}


def set_category(ctx: ChangeContext, key: str, enabled: bool) -> dict:
    policies.set_category_enabled(ctx.conn, key, enabled)
    _audit(ctx, "category.toggle", f"{key} -> {'on' if enabled else 'off'}")
    _publish_rpz(ctx)
    return category_view(ctx.conn, key)


def update_ml(ctx: ChangeContext, payload: Mapping) -> dict:
    threshold = payload.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not ML_MIN <= threshold <= ML_MAX:
        raise ValidationError(f"Threshold must be a number between {ML_MIN} and {ML_MAX}", "threshold")
    auto_block = validate_bool(payload, "auto_block", "Auto-block")
    settings.put(ctx.conn, "ml_threshold", round(float(threshold), 2))
    policies.set_category_enabled(ctx.conn, "ml", auto_block)  # the ML category is the auto-block switch
    _audit(ctx, "ml.update", f"threshold {threshold:.2f}, auto-block {'on' if auto_block else 'off'}")
    _publish_rpz(ctx)
    return ml_view(ctx.conn)


def sync_feeds(ctx: ChangeContext, rng: random.Random, fetch: feeds.Fetch | None = None) -> dict:
    """demo: simulated feed download. bind: download the real threat feeds, then rewrite the firewall zones."""
    if ctx.bind is None:
        synced, failed = policies.simulate_feed_sync(ctx.conn, now=ctx.now, rng=rng), []
    else:
        results = feeds.sync(ctx.conn, now=ctx.now, fetch=fetch or feeds.download)
        synced, failed = sum(result.ok for result in results), [result.category for result in results if not result.ok]
        _publish_rpz(ctx, force=True)
    _audit(ctx, "feeds.sync", f"{synced} feeds" + (f", failed: {', '.join(failed)}" if failed else ""))
    return {"synced": synced, "failed": failed, "categories": policies.list_categories(ctx.conn)}


# --- server settings and DNSSEC -------------------------------------------------------------------

def _address_list(value: object, field: str, validator: Callable[[object, str], str], label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValidationError(f"Add at least one {label}", field)
    if len(value) > MAX_LIST_ITEMS:
        raise ValidationError(f"At most {MAX_LIST_ITEMS} entries are allowed", field)
    return list(dict.fromkeys(validator(item, field) for item in value))


def _validated_settings(payload: Mapping) -> dict:
    return {
        "forwarders": _address_list(payload.get("forwarders"), "forwarders", validate_ip, "forwarder"),
        "acl": _address_list(payload.get("acl"), "acl", validate_cidr, "network"),
        "retention_days": validate_int(payload.get("retention_days"), "retention_days", 1, 90, "Retention"),
        "rrl_rps": validate_int(payload.get("rrl_rps"), "rrl_rps", 1, 1000, "Rate limit"),
        "anonymize_clients": validate_bool(payload, "anonymize_clients", "Anonymize clients"),
    }


def update_settings(ctx: ChangeContext, payload: Mapping) -> dict:
    values = _validated_settings(payload)
    previous = settings.get_many(ctx.conn, SETTINGS_KEYS)
    settings.put_many(ctx.conn, values)
    try:
        if ctx.bind is not None:
            ctx.bind.publish_config(ctx.conn, ctx.cfg)
    except BindError as error:
        if error.stage == "check":
            settings.put_many(ctx.conn, previous)  # BIND refused it: keep the configuration that works
            raise
        _audit(ctx, "settings.update", ", ".join(values))  # saved; only the reload failed
        raise
    _audit(ctx, "settings.update", ", ".join(values))
    return settings.get_many(ctx.conn, SETTINGS_KEYS)


def sign_zone(ctx: ChangeContext) -> dict:
    """demo: simulate a fresh signature. bind: `rndc sign` (named's dnssec-policy owns the keys)."""
    zone = ctx.cfg.zone
    if ctx.bind is None:
        state = settings.get(ctx.conn, "dnssec") or {}
        settings.put(ctx.conn, "dnssec", {**state, "enabled": True, "signed_at": ctx.now,
                                          "expires_at": ctx.now + DNSSEC_VALIDITY})
        with ctx.conn:
            records.bump_serial(ctx.conn, zone, ctx.now)
    else:
        ctx.bind.sign(zone)
        dnssec.reset_cache()
    _audit(ctx, "dnssec.sign", zone)
    return {"zone": zone}

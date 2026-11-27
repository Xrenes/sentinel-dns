"""First-run setup: settings, DNSSEC metadata, categories, default zones, demo seed and admin user."""
from __future__ import annotations

import secrets
import sqlite3

from ..config import Config
from ..demo import pools
from ..passwords import hash_password
from ..repositories import policies, records, settings, users
from ..validators import RecordInput, validate_record

DNSSEC_VALIDITY = 30 * 86_400
LEGACY_ML_SWITCH = "ml_auto_block"  # replaced by the "ml" category switch
LEGACY_SAMPLE_FLAG = "blocklist_seeded"  # set by installs that started bind mode with the sample lists
REVERSE_HOSTS = (
    ("10", "ns1"), ("20", "www"), ("25", "mail"), ("30", "files"), ("40", "printer"),
    ("101", "lab-pc-01"), ("102", "lab-pc-02"), ("103", "lab-pc-03"),
    ("104", "lab-pc-04"), ("105", "lab-pc-05"), ("106", "lab-pc-06"),
)


def _forward_defaults(zone: str) -> list[dict]:
    return [
        {"name": "@", "type": "NS", "value": "ns1"},
        {"name": "@", "type": "A", "value": "192.168.56.10"},
        {"name": "ns1", "type": "A", "value": "192.168.56.10"},
        {"name": "www", "type": "A", "value": "192.168.56.20"},
        {"name": "www", "type": "AAAA", "value": "fd00:56::20"},
        {"name": "mail", "type": "A", "value": "192.168.56.25"},
        {"name": "files", "type": "A", "value": "192.168.56.30"},
        {"name": "printer", "type": "A", "value": "192.168.56.40"},
        {"name": "portal", "type": "CNAME", "value": "www"},
        {"name": "@", "type": "MX", "value": "mail", "priority": 10},
        {"name": "@", "type": "TXT", "value": "v=spf1 mx -all"},
        {"name": "_dmarc", "type": "TXT", "value": f"v=DMARC1; p=quarantine; rua=mailto:admin@{zone}"},
    ]


def _reverse_defaults(forward_zone: str) -> list[dict]:
    return [
        {"name": "@", "type": "NS", "value": f"ns1.{forward_zone}"},
        *({"name": octet, "type": "PTR", "value": f"{host}.{forward_zone}"} for octet, host in REVERSE_HOSTS),
    ]


def _validated(zone: str, kind: str, payloads: list[dict]) -> list[RecordInput]:
    return [validate_record(zone, kind, payload) for payload in payloads]


def _ensure_zones(conn: sqlite3.Connection, cfg: Config, now: int) -> None:
    plans = (
        (cfg.zone, "forward", _forward_defaults(cfg.zone), cfg.mode == "demo"),  # never claim BIND signs it
        (cfg.reverse_zone, "reverse", _reverse_defaults(cfg.zone), False),
    )
    for name, kind, payloads, dnssec in plans:
        if records.get_zone(conn, name) is None:
            records.create_zone(conn, name, kind, _validated(name, kind, payloads), dnssec=dnssec, now=now)


def new_dnssec_state(zone: str, now: int) -> dict:
    """Key metadata shown on the DNSSEC panel (simulated values in demo mode)."""
    ksk = 10_000 + secrets.randbelow(50_000)
    zsk = 10_000 + secrets.randbelow(50_000)
    digest = secrets.token_hex(32).upper()
    return {
        "enabled": True,
        "algorithm": "ECDSAP256SHA256",
        "algorithm_id": 13,
        "ksk_tag": ksk,
        "zsk_tag": zsk,
        "signed_at": now,
        "expires_at": now + DNSSEC_VALIDITY,
        "ds_record": f"{zone}. 3600 IN DS {ksk} 13 2 {digest}",
    }


def _seed_demo(conn: sqlite3.Connection, now: int) -> None:
    if settings.get(conn, "demo_seeded", False):
        return
    policies.seed_blocklist(conn, pools.BLOCKLIST)
    existing = {rule["domain"] for rule in policies.list_rules(conn)}
    for domain, action, category, note in pools.CUSTOM_RULES:
        if domain not in existing:
            policies.create_rule(conn, domain=domain, action=action, category=category, note=note,
                                 username="system", now=now)
    settings.put(conn, "demo_seeded", True)


def _drop_sample_lists(conn: sqlite3.Connection) -> None:
    """bind mode: older installs started the firewall with the demo pool's sample names; real feeds replace them
    (dnsctl blocklist update / Sync Feeds), so a real server never enforces made-up entries."""
    if not settings.get(conn, LEGACY_SAMPLE_FLAG, False):
        return
    policies.drop_entries(conn, pools.BLOCKLIST)
    settings.delete(conn, LEGACY_SAMPLE_FLAG)


def _migrate_ml_switch(conn: sqlite3.Connection) -> None:
    """Older databases kept a separate ml_auto_block setting next to the ML category switch."""
    legacy = settings.get(conn, LEGACY_ML_SWITCH)
    if legacy is None:
        return
    if not legacy:  # keep "monitor only" as the administrator left it
        policies.set_category_enabled(conn, "ml", False)
    settings.delete(conn, LEGACY_ML_SWITCH)


def bootstrap(conn: sqlite3.Connection, cfg: Config, *, now: int) -> None:
    settings.ensure_defaults(conn, settings.DEFAULTS)
    if cfg.mode == "demo" and settings.get(conn, "dnssec") is None:  # never fabricate keys for real BIND
        settings.put(conn, "dnssec", new_dnssec_state(cfg.zone, now - 3 * 3600))
    policies.ensure_categories(conn, demo=cfg.mode == "demo", now=now)
    _migrate_ml_switch(conn)
    _ensure_zones(conn, cfg, now)
    if cfg.mode == "demo":
        _seed_demo(conn, now)
    else:
        _drop_sample_lists(conn)


def ensure_admin(conn: sqlite3.Connection, *, password: str | None, now: int) -> str | None:
    """Create the first admin account. Returns the generated password when none was supplied."""
    if users.count_users(conn) > 0:
        return None
    generated = None if password else secrets.token_urlsafe(12)
    # A generated password lives in a file on disk, so it must be replaced at the first login.
    users.create_user(conn, "admin", hash_password(password or generated or ""), "admin", now,
                      must_change=generated is not None)
    return generated

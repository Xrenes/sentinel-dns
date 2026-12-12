"""Blocklist categories, custom allow/block rules and the policy snapshot used for decisions."""
from __future__ import annotations

import random
import sqlite3
import threading
from collections.abc import Iterable, Mapping

from ..catalog import CATEGORIES, CATEGORY_BY_KEY, FEED_CATEGORIES
from ..db import rows_to_dicts
from ..errors import NotFoundError, ValidationError
from ..policy import PolicySnapshot
from . import settings

_RULE_COLUMNS = "id, domain, action, category, note, created_by, created_at"
_DEVICE_RULE_COLUMNS = "id, client, domain, action, category, note, created_by, created_at"
MAX_DEVICES = 8  # each device gets its own BIND view, which loads its own copy of the feeds zone
SYNC_AGE_SECONDS = 2 * 3600
MAX_CACHED_SNAPSHOTS = 8
# Cheap fingerprint of everything a PolicySnapshot is built from (no full read of the blocklist).
_SIGNATURE = (
    "SELECT (SELECT group_concat(part, ',') FROM (SELECT category || ':' || COUNT(*) || ':' || SUM(length(domain)) "
    "|| ':' || MAX(domain) AS part FROM blocklist GROUP BY category ORDER BY category)), "
    "(SELECT COUNT(*) || ':' || IFNULL(MAX(id), 0) FROM custom_rules), "
    "(SELECT COUNT(*) || ':' || IFNULL(MAX(id), 0) FROM device_rules), "
    "(SELECT group_concat(key || ':' || enabled, ',') FROM (SELECT key, enabled FROM categories ORDER BY key)), "
    "(SELECT group_concat(name, ',') FROM (SELECT name FROM zones ORDER BY name)), "
    "(SELECT value FROM settings WHERE key = 'protection')"
)
_SNAPSHOT_LOCK = threading.Lock()
_SNAPSHOTS: dict[str, tuple[tuple, PolicySnapshot]] = {}


def ensure_categories(conn: sqlite3.Connection, *, demo: bool, now: int) -> None:
    rows = [
        (c.key, c.demo_count if demo else 0,
         now - SYNC_AGE_SECONDS if demo and c.key in FEED_CATEGORIES else None)
        for c in CATEGORIES
    ]
    with conn:
        conn.executemany(
            "INSERT OR IGNORE INTO categories (key, enabled, domain_count, last_synced_at) "
            "VALUES (?, 1, ?, ?)",
            rows,
        )


def list_categories(conn: sqlite3.Connection) -> list[dict]:
    state = {row["key"]: row for row in conn.execute("SELECT * FROM categories")}
    dynamic = {
        "other": conn.execute("SELECT COUNT(*) FROM custom_rules WHERE action = 'block'").fetchone()[0],
    }
    return [
        {
            "key": c.key, "name": c.name, "color": c.color, "severity": c.severity,
            "description": c.description, "feed": c.feed, "is_feed": c.key in FEED_CATEGORIES,
            "enabled": bool(state[c.key]["enabled"]),
            "domain_count": dynamic.get(c.key, state[c.key]["domain_count"]),
            "last_synced_at": state[c.key]["last_synced_at"],
        }
        for c in CATEGORIES
        if c.key in state
    ]


def category_domains(conn: sqlite3.Connection, key: str, *, search: str = "", limit: int = 100,
                     offset: int = 0) -> dict:
    """One page of the names a category blocks, alphabetical, optionally filtered by a substring."""
    if key == "other":
        source, where, params = "custom_rules", "action = 'block'", []
    else:
        source, where, params = "blocklist", "category = ?", [key]
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where += " AND domain LIKE ? ESCAPE '\\'"
        params.append(f"%{escaped}%")
    total = conn.execute(f"SELECT COUNT(*) FROM {source} WHERE {where}", params).fetchone()[0]
    rows = conn.execute(f"SELECT domain FROM {source} WHERE {where} ORDER BY domain LIMIT ? OFFSET ?",
                        [*params, limit, offset]).fetchall()
    return {"key": key, "total": total, "offset": offset, "domains": [row[0] for row in rows]}


def set_category_enabled(conn: sqlite3.Connection, key: str, enabled: bool) -> None:
    if key not in CATEGORY_BY_KEY:
        raise NotFoundError(f"Unknown category '{key}'")
    with conn:
        conn.execute("UPDATE categories SET enabled = ? WHERE key = ?", (int(enabled), key))


def simulate_feed_sync(conn: sqlite3.Connection, *, now: int, rng: random.Random) -> int:
    """Demo mode: pretend each enabled feed downloaded a few new domains."""
    keys = [
        row["key"] for row in conn.execute("SELECT key FROM categories WHERE enabled = 1")
        if row["key"] in FEED_CATEGORIES
    ]
    with conn:
        conn.executemany(
            "UPDATE categories SET domain_count = domain_count + ?, last_synced_at = ? WHERE key = ?",
            [(rng.randint(3, 140), now, key) for key in keys],
        )
    return len(keys)


def replace_category_list(conn: sqlite3.Connection, category: str, domains: Iterable[str], *, now: int) -> int:
    """bind mode: swap a category's names for a freshly downloaded list in one transaction; returns how many it holds.

    A name already listed under another category keeps that category (one row per name).
    """
    with conn:
        conn.execute("DELETE FROM blocklist WHERE category = ?", (category,))
        conn.executemany("INSERT OR IGNORE INTO blocklist (domain, category) VALUES (?, ?)",
                         ((domain, category) for domain in domains))
        count = conn.execute("SELECT COUNT(*) FROM blocklist WHERE category = ?", (category,)).fetchone()[0]
        conn.execute("UPDATE categories SET domain_count = ?, last_synced_at = ? WHERE key = ?",
                     (count, now, category))
    return count


def drop_entries(conn: sqlite3.Connection, entries: Mapping[str, Iterable[str]]) -> None:
    """Delete exact (name, category) pairs, e.g. an older install's sample names; the feeds count as never synced."""
    with conn:
        conn.executemany("DELETE FROM blocklist WHERE domain = ? AND category = ?",
                         [(domain, category) for category, domains in entries.items() for domain in domains])
        conn.executemany(
            "UPDATE categories SET domain_count = (SELECT COUNT(*) FROM blocklist WHERE category = ?), "
            "last_synced_at = NULL WHERE key = ?",
            [(key, key) for key in FEED_CATEGORIES],
        )


def seed_blocklist(conn: sqlite3.Connection, entries: Mapping[str, Iterable[str]]) -> None:
    with conn:
        conn.executemany(
            "INSERT OR IGNORE INTO blocklist (domain, category) VALUES (?, ?)",
            [(domain, category) for category, domains in entries.items() for domain in domains],
        )


def list_rules(conn: sqlite3.Connection) -> list[dict]:
    return rows_to_dicts(conn.execute(f"SELECT {_RULE_COLUMNS} FROM custom_rules ORDER BY id DESC"))


def get_rule(conn: sqlite3.Connection, rule_id: int) -> dict | None:
    row = conn.execute(f"SELECT {_RULE_COLUMNS} FROM custom_rules WHERE id = ?", (rule_id,)).fetchone()
    return dict(row) if row else None


def create_rule(conn: sqlite3.Connection, *, domain: str, action: str, category: str, note: str,
                username: str, now: int, replace: bool = False) -> dict:
    """Insert a rule; with replace=True an existing rule for the domain is swapped in one transaction."""
    try:
        with conn:
            if replace:
                conn.execute("DELETE FROM custom_rules WHERE domain = ?", (domain,))
            cursor = conn.execute(
                "INSERT INTO custom_rules (domain, action, category, note, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (domain, action, category, note, username, now),
            )
    except sqlite3.IntegrityError:
        raise ValidationError(f"A rule for '{domain}' already exists", "domain") from None
    rule = get_rule(conn, cursor.lastrowid)
    if rule is None:
        raise NotFoundError("Rule was not saved")
    return rule


def delete_rule(conn: sqlite3.Connection, rule_id: int) -> dict:
    rule = get_rule(conn, rule_id)
    if rule is None:
        raise NotFoundError(f"Rule {rule_id} does not exist")
    with conn:
        conn.execute("DELETE FROM custom_rules WHERE id = ?", (rule_id,))
    return rule


def list_device_rules(conn: sqlite3.Connection) -> list[dict]:
    return rows_to_dicts(conn.execute(f"SELECT {_DEVICE_RULE_COLUMNS} FROM device_rules ORDER BY client, domain"))


def devices(conn: sqlite3.Connection) -> list[str]:
    """Clients (CIDR) that have at least one device rule, in a stable order."""
    return [row[0] for row in conn.execute("SELECT DISTINCT client FROM device_rules ORDER BY client")]


def get_device_rule(conn: sqlite3.Connection, rule_id: int) -> dict | None:
    row = conn.execute(f"SELECT {_DEVICE_RULE_COLUMNS} FROM device_rules WHERE id = ?", (rule_id,)).fetchone()
    return dict(row) if row else None


def create_device_rule(conn: sqlite3.Connection, *, client: str, domain: str, category: str, note: str,
                       username: str, now: int, action: str = "block") -> dict:
    known = devices(conn)
    if client not in known and len(known) >= MAX_DEVICES:
        raise ValidationError(f"At most {MAX_DEVICES} devices can have their own rules", "client")
    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO device_rules (client, domain, action, category, note, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (client, domain, action, category, note, username, now),
            )
    except sqlite3.IntegrityError:
        what = "the whole Internet" if domain == "*" else f"'{domain}'"
        raise ValidationError(f"{client} already has a rule for {what}", "domain") from None
    rule = get_device_rule(conn, cursor.lastrowid)
    if rule is None:
        raise NotFoundError("Rule was not saved")
    return rule


def delete_device_rule(conn: sqlite3.Connection, rule_id: int) -> dict:
    rule = get_device_rule(conn, rule_id)
    if rule is None:
        raise NotFoundError(f"Device rule {rule_id} does not exist")
    with conn:
        conn.execute("DELETE FROM device_rules WHERE id = ?", (rule_id,))
    return rule


def _database_key(conn: sqlite3.Connection) -> str:
    return conn.execute("PRAGMA database_list").fetchone()[2] or f"memory:{id(conn)}"


def load_snapshot(conn: sqlite3.Connection) -> PolicySnapshot:
    """The current policy. Real feeds hold hundreds of thousands of names, so the snapshot is reused (across
    connections and threads) until a list, rule, category switch or local zone changes."""
    key, signature = _database_key(conn), tuple(conn.execute(_SIGNATURE).fetchone())
    with _SNAPSHOT_LOCK:
        cached = _SNAPSHOTS.get(key)
    if cached is not None and cached[0] == signature:
        return cached[1]
    snapshot = _read_snapshot(conn)
    with _SNAPSHOT_LOCK:
        _SNAPSHOTS.pop(key, None)
        _SNAPSHOTS[key] = (signature, snapshot)
        while len(_SNAPSHOTS) > MAX_CACHED_SNAPSHOTS:
            _SNAPSHOTS.pop(next(iter(_SNAPSHOTS)))
    return snapshot


def _read_snapshot(conn: sqlite3.Connection) -> PolicySnapshot:
    rules = conn.execute("SELECT domain, action, category FROM custom_rules").fetchall()
    enabled = frozenset(row["key"] for row in conn.execute("SELECT key FROM categories WHERE enabled = 1")
                        if row["key"] in CATEGORY_BY_KEY)  # a category this version no longer has blocks nothing
    per_device: dict[str, dict[str, str]] = {}
    allow_device: dict[str, set[str]] = {}
    for row in conn.execute("SELECT client, domain, action, category FROM device_rules"):
        if row["action"] == "allow":
            allow_device.setdefault(row["client"], set()).add(row["domain"])
        else:
            per_device.setdefault(row["client"], {})[row["domain"]] = row["category"]
    return PolicySnapshot(
        device_rules=per_device,
        device_allow={client: frozenset(names) for client, names in allow_device.items()},
        enabled=enabled,
        blocklist={row["domain"]: row["category"] for row in conn.execute("SELECT domain, category FROM blocklist")},
        block_rules={row["domain"]: row["category"] for row in rules if row["action"] == "block"},
        allow_rules=frozenset(row["domain"] for row in rules if row["action"] == "allow"),
        local_zones=tuple(row["name"] for row in conn.execute("SELECT name FROM zones")),
        protection=settings.protection_on(settings.get(conn, "protection")),
    )

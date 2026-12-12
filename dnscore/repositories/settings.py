"""Key/value application settings, stored as JSON."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

PRIVATE_NETWORKS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
)

DEFAULTS: dict[str, Any] = {
    "forwarders": ["1.1.1.1", "8.8.8.8"],
    # Every private (RFC 1918 / ULA / link-local) network, so home and office LANs on any
    # subnet or Wi-Fi band can resolve out of the box. Public addresses stay refused.
    "acl": list(PRIVATE_NETWORKS),
    "retention_days": 7,
    "rrl_rps": 20,
    "anonymize_clients": False,
    # The master switch: off = Sentinel still answers every lookup but blocks nothing (no response policy)
    "protection": {"enabled": True},
}

_UPSERT = (
    "INSERT INTO settings (key, value) VALUES (?, ?) "
    "ON CONFLICT (key) DO UPDATE SET value = excluded.value"
)


def get(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return DEFAULTS.get(key, default)
    return json.loads(row["value"])


def get_many(conn: sqlite3.Connection, keys: Iterable[str]) -> dict[str, Any]:
    return {key: get(conn, key) for key in keys}


def protection_on(value: Any) -> bool:
    """Whether a stored "protection" value means on (anything but an explicit off keeps protecting)."""
    return not (isinstance(value, Mapping) and value.get("enabled") is False)


def protection(conn: sqlite3.Connection) -> dict[str, Any]:
    """The master switch: {"enabled", "since" (when it last changed), "by" (who changed it)}."""
    value = get(conn, "protection")
    stored = value if isinstance(value, Mapping) else {}
    return {"enabled": protection_on(value), "since": stored.get("since"), "by": stored.get("by")}


def put(conn: sqlite3.Connection, key: str, value: Any) -> None:
    with conn:
        conn.execute(_UPSERT, (key, json.dumps(value)))


def put_many(conn: sqlite3.Connection, values: Mapping[str, Any]) -> None:
    with conn:
        conn.executemany(_UPSERT, [(key, json.dumps(value)) for key, value in values.items()])


def delete(conn: sqlite3.Connection, key: str) -> None:
    with conn:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))


def ensure_defaults(conn: sqlite3.Connection, values: Mapping[str, Any]) -> None:
    with conn:
        conn.executemany(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
            [(key, json.dumps(value)) for key, value in values.items()],
        )

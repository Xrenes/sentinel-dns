"""Per-device (client IP) traffic: who uses the DNS server, how much, and what was blocked for them."""
from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import tzinfo

from ..catalog import SOURCE_LABELS, category_view
from ..db import rows_to_dicts
from ..timeutil import to_local
from . import records, settings
from .stats import _boundaries

SEVERE = ("critical", "high")
NAME_MAX = 40


def device_names(conn: sqlite3.Connection) -> dict[str, str]:
    """IP -> device name: names an admin gave win over PTR hostnames from the reverse zone."""
    return {**records.ptr_hostnames(conn), **settings.get(conn, "device_names", {})}


def set_device_name(conn: sqlite3.Connection, ip: str, name: str) -> None:
    """Name a device (an empty name removes it, falling back to the PTR hostname if any)."""
    names = dict(settings.get(conn, "device_names", {}))
    if name:
        names[ip] = name
    else:
        names.pop(ip, None)
    settings.put(conn, "device_names", names)


def overview(conn: sqlite3.Connection, since: int, hostnames: Mapping[str, str]) -> dict:
    """KPI totals plus one row per device seen since `since`, busiest first."""
    rows = rows_to_dicts(conn.execute(
        "SELECT client_ip, COUNT(*) AS queries, COALESCE(SUM(action = 'blocked'), 0) AS blocked, "
        "COALESCE(SUM(action = 'blocked' AND severity IN ('critical', 'high')), 0) AS threats, "
        "COUNT(DISTINCT domain) AS domains, MAX(ts) AS last_seen "
        "FROM query_log WHERE ts >= ? GROUP BY client_ip ORDER BY queries DESC",
        (since,),
    ))
    top = {
        row["client_ip"]: row["category"]
        for row in conn.execute(
            "SELECT client_ip, category, COUNT(*) AS n FROM query_log WHERE ts >= ? AND action = 'blocked' "
            "AND category IS NOT NULL GROUP BY client_ip, category ORDER BY n", (since,))
    }  # ordered ascending, so the last (largest) category per client wins
    clients = [
        {**row, "hostname": hostnames.get(row["client_ip"]),
         "top_category": category_view(top[row["client_ip"]]) if row["client_ip"] in top else None}
        for row in rows
    ]
    return {
        "summary": {
            "users": len(clients),
            "queries": sum(c["queries"] for c in clients),
            "blocked": sum(c["blocked"] for c in clients),
            "threats": sum(c["threats"] for c in clients),
        },
        "clients": clients,
    }


def detail(conn: sqlite3.Connection, client_ip: str, *, since: int, now: int, range_key: str,
           tz: tzinfo | None, hostnames: Mapping[str, str]) -> dict:
    """One device's report: totals, traffic over time, blocked categories, top sites and recent threats."""
    row = conn.execute(
        "SELECT COUNT(*) AS queries, COALESCE(SUM(action = 'blocked'), 0) AS blocked, "
        "COALESCE(SUM(action = 'blocked' AND severity IN ('critical', 'high')), 0) AS threats, "
        "COUNT(DISTINCT domain) AS domains, MAX(ts) AS last_seen, MIN(ts) AS first_seen "
        "FROM query_log WHERE client_ip = ? AND ts >= ?", (client_ip, since)).fetchone()

    edges = _boundaries(now, range_key, tz)
    starts, ends = edges[:-1], edges[1:]
    bucket = "CASE " + " ".join(f"WHEN ts < ? THEN {i}" for i in range(len(ends))) + " END"
    by_bucket = {
        r["b"]: r for r in conn.execute(
            f"SELECT {bucket} AS b, COUNT(*) AS total, SUM(action = 'blocked') AS blocked FROM query_log "
            "WHERE client_ip = ? AND ts >= ? AND ts <= ? GROUP BY b", (*ends, client_ip, starts[0], now))
    }
    label_format = "%a %d" if range_key == "7d" else "%H:00"

    categories = rows_to_dicts(conn.execute(
        "SELECT category, COUNT(*) AS count FROM query_log WHERE client_ip = ? AND ts >= ? "
        "AND action = 'blocked' AND category IS NOT NULL GROUP BY category ORDER BY count DESC",
        (client_ip, since)))
    top_sites = rows_to_dicts(conn.execute(
        "SELECT domain, COUNT(*) AS count FROM query_log WHERE client_ip = ? AND ts >= ? "
        "AND action = 'allowed' GROUP BY domain ORDER BY count DESC LIMIT 10", (client_ip, since)))
    blocked_sites = rows_to_dicts(conn.execute(
        "SELECT domain, COUNT(*) AS count, MAX(category) AS category FROM query_log WHERE client_ip = ? "
        "AND ts >= ? AND action = 'blocked' GROUP BY domain ORDER BY count DESC LIMIT 10", (client_ip, since)))
    threats = rows_to_dicts(conn.execute(
        "SELECT ts, domain, qtype, category, source, severity FROM query_log WHERE client_ip = ? AND ts >= ? "
        "AND action = 'blocked' ORDER BY ts DESC LIMIT 15", (client_ip, since)))
    return {
        "client_ip": client_ip,
        "hostname": hostnames.get(client_ip),
        "summary": dict(row),
        "traffic": {
            "labels": [to_local(ts, tz).strftime(label_format) for ts in starts],
            "allowed": [(by_bucket[i]["total"] - by_bucket[i]["blocked"]) if i in by_bucket else 0
                        for i in range(len(starts))],
            "blocked": [by_bucket[i]["blocked"] if i in by_bucket else 0 for i in range(len(starts))],
        },
        "categories": [{**c, "category": category_view(c["category"])} for c in categories],
        "top_sites": top_sites,
        "blocked_sites": [{**b, "category": category_view(b["category"]) if b["category"] else None}
                          for b in blocked_sites],
        "threats": [{**t, "category": category_view(t["category"]) if t["category"] else None,
                     "source_label": SOURCE_LABELS.get(t["source"] or "", "")} for t in threats],
    }

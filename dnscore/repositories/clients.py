"""Per-device (client IP) traffic: who uses the DNS server, how much, and what was blocked for them."""
from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from datetime import tzinfo

from ..apps import app_filter, app_for, estimate_minutes, group_apps
from ..catalog import SOURCE_LABELS, category_view
from ..db import rows_to_dicts
from ..timeutil import to_local
from . import records, settings
from .stats import _boundaries

SEVERE = ("critical", "high")
NAME_MAX = 40
ACTIVE_SECONDS = 300  # a device that looked something up in the last 5 minutes counts as active now
ACTIVITY_MAX = 200
SEARCH_MAX = 100
MAX_APPS = 40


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


def overview(conn: sqlite3.Connection, since: int, hostnames: Mapping[str, str], now: int | None = None) -> dict:
    """KPI totals plus one row per device seen since `since`, busiest first (active: seen in the last 5 min)."""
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
         "active": now is not None and now - row["last_seen"] <= ACTIVE_SECONDS,
         "top_category": category_view(top[row["client_ip"]]) if row["client_ip"] in top else None}
        for row in rows
    ]
    return {
        "summary": {
            "users": len(clients),
            "active": sum(c["active"] for c in clients),
            "queries": sum(c["queries"] for c in clients),
            "blocked": sum(c["blocked"] for c in clients),
            "threats": sum(c["threats"] for c in clients),
        },
        "clients": clients,
    }


def _zones(conn: sqlite3.Connection) -> tuple[str, ...]:
    return tuple(row[0] for row in conn.execute("SELECT name FROM zones ORDER BY name"))


def apps(conn: sqlite3.Connection, client_ip: str, *, since: int) -> tuple[list[dict], int]:
    """The device's lookups grouped into apps / sites with an estimate of the time it used each (dnscore.apps),
    and its estimated time online in all (apps used side by side count once).

    Grouped per (name, minute) in SQL first, so a week of a busy phone stays a few thousand rows."""
    rows = [(r[0], r[1], r[2], r[3] or 0, r[4]) for r in conn.execute(
        "SELECT domain, ts / 60 AS minute, COUNT(*) AS n, SUM(action = 'blocked') AS b, MAX(ts) AS last "
        "FROM query_log WHERE client_ip = ? AND ts >= ? GROUP BY domain, minute", (client_ip, since))]
    online = estimate_minutes(minute for _, minute, lookups, blocked, _ in rows if lookups > blocked)
    return group_apps(rows, _zones(conn))[:MAX_APPS], online


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _like(text: str) -> str:
    return f"%{_escape(text)}%"


def activity(conn: sqlite3.Connection, client_ip: str, *, limit: int = 50, before: tuple[int, int] | None = None,
             after_id: int | None = None, action: str | None = None, search: str = "",
             app: str | None = None) -> dict:
    """The device's lookups, newest first: one page before (ts, id), or everything newer than after_id (live)."""
    zones = _zones(conn)
    where, params = ["client_ip = ?"], [client_ip]
    if action:
        where.append("action = ?")
        params.append(action)
    if search:
        where.append("domain LIKE ? ESCAPE '\\'")
        params.append(_like(search[:SEARCH_MAX].lower()))
    suffixes = app_filter(app, zones) if app else None
    if app and suffixes is None:
        return {"items": [], "next": None}
    if suffixes:
        where.append("(" + " OR ".join("domain = ? OR domain LIKE ? ESCAPE '\\'" for _ in suffixes) + ")")
        for suffix in suffixes:
            params += [suffix, "%" + _escape("." + suffix)]
    if before is not None:
        where.append("(ts, id) < (?, ?)")
        params += list(before)
    if after_id is not None:
        where.append("id > ?")
        params.append(after_id)
    count = max(1, min(limit, ACTIVITY_MAX))
    rows = rows_to_dicts(conn.execute(
        "SELECT id, ts, domain, qtype, action, rcode, category, source, severity FROM query_log "
        f"WHERE {' AND '.join(where)} ORDER BY ts DESC, id DESC LIMIT ?", (*params, count)))
    items = []
    for row in rows:
        group = app_for(row["domain"], zones)
        if app and group.key != app:  # a more specific app owns this name (e.g. YouTube inside googleapis.com)
            continue
        items.append({**row, "app": group.name, "app_key": group.key,
                      "category": category_view(row["category"]) if row["category"] else None,
                      "source_label": SOURCE_LABELS.get(row["source"] or "", "")})
    last = rows[-1] if len(rows) == count else None
    return {"items": items, "next": [last["ts"], last["id"]] if last else None}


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
    last_ever = conn.execute("SELECT MAX(ts) FROM query_log WHERE client_ip = ?", (client_ip,)).fetchone()[0]
    groups, online = apps(conn, client_ip, since=since)
    return {
        "client_ip": client_ip,
        "hostname": hostnames.get(client_ip),
        "active": bool(last_ever and now - last_ever <= ACTIVE_SECONDS),
        "last_seen": last_ever,
        "summary": {**dict(row), "apps": len(groups), "minutes": online},
        "apps": groups,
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

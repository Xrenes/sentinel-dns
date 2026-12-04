"""Aggregations over the query log for the dashboard and analytics pages."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping
from datetime import tzinfo

from ..catalog import SOURCE_LABELS, category_view
from ..db import rows_to_dicts
from ..timeutil import day_starts, hour_start, local_midnight, to_local
from . import bindstats


def _pct(part: float, whole: float) -> float:
    return round(part / whole * 100, 1) if whole else 0.0


def _rounded(value: float | None, digits: int, scale: float = 1) -> float | None:
    """None stays None: no measured rows means "not known", not zero."""
    return None if value is None else round(value * scale, digits)


# Rows read from BIND's log (measured = 0) carry no latency or cache data. In bind mode the latency and
# cache figures come from named's own counters (table bind_stats) instead; they win wherever they exist.
_MEASURED_MS = "AVG(CASE WHEN measured = 1 THEN response_ms END)"
_MEASURED_CACHE = "AVG(CASE WHEN action = 'allowed' AND measured = 1 THEN cached END)"


def _latency_and_cache(conn: sqlite3.Connection, start: int, end: int, measured_ms: float | None,
                       measured_cache: float | None) -> tuple[float | None, float | None]:
    """(avg ms, cache ratio 0-1): named's sampled counters when there are any, else the measured rows."""
    bind_ms, bind_cache = bindstats.window(conn, start, end)
    if bind_cache is not None:
        return bind_ms, bind_cache
    return measured_ms, measured_cache


def summary(conn: sqlite3.Connection, now: int, tz: tzinfo | None = None) -> dict:
    today = local_midnight(now, tz)
    yesterday_start = local_midnight(today - 1, tz)  # the real previous calendar day (23/24/25 h)
    yesterday_end = min(yesterday_start + (now - today), today)
    row = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(action = 'blocked'), 0) AS blocked, "
        f"COALESCE(SUM(severity = 'critical'), 0) AS critical, {_MEASURED_MS} AS avg_ms, "
        f"{_MEASURED_CACHE} AS cache_rate "
        "FROM query_log WHERE ts >= ? AND ts <= ?",
        (today, now),
    ).fetchone()
    yesterday = conn.execute(
        "SELECT COUNT(*) FROM query_log WHERE ts >= ? AND ts < ?",
        (yesterday_start, yesterday_end),
    ).fetchone()[0]
    total, blocked = row["total"], row["blocked"]
    allowed = total - blocked
    avg_ms, cache_rate = _latency_and_cache(conn, today, now, row["avg_ms"], row["cache_rate"])
    return {
        "queries_today": total,
        "queries_yesterday": yesterday,
        "change_pct": round((total - yesterday) / yesterday * 100, 1) if yesterday else None,
        "blocked_today": blocked,
        "critical_today": row["critical"],
        "allowed_today": allowed,
        "allow_rate": _pct(allowed, total),
        "avg_response_ms": _rounded(avg_ms, 2),
        "cache_hit_rate": _rounded(cache_rate, 1, 100),
    }


_SEVERE_ONLY = "AND severity IN ('critical', 'high', 'medium')"


def _latest_blocked(conn: sqlite3.Connection, since: int, limit: int, *, severe_only: bool) -> list[dict]:
    # The optional filter is a fixed SQL fragment; all values are bound parameters.
    severity_filter = _SEVERE_ONLY if severe_only else ""
    return rows_to_dicts(conn.execute(
        "SELECT q.domain, q.category, q.source, q.severity, q.confidence, q.ts AS last_seen, t.hits "
        "FROM (SELECT domain, MAX(id) AS last_id, COUNT(*) AS hits FROM query_log "
        f"      WHERE action = 'blocked' AND ts >= ? {severity_filter} "
        "      GROUP BY domain ORDER BY last_id DESC LIMIT ?) t "
        "JOIN query_log q ON q.id = t.last_id ORDER BY q.id DESC",
        (since, limit),
    ))


def recent_threats(conn: sqlite3.Connection, now: int, limit: int = 5) -> list[dict]:
    """Latest blocked domains, preferring real threats over low-severity ad/tracker blocks."""
    since = now - 86_400
    severe = _latest_blocked(conn, since, limit, severe_only=True)
    seen = {row["domain"] for row in severe}
    filler = [row for row in _latest_blocked(conn, since, limit * 2, severe_only=False) if row["domain"] not in seen]
    chosen = (severe + filler)[:limit]
    return [
        {**row, "category": category_view(row["category"]), "source_label": SOURCE_LABELS.get(row["source"], "")}
        for row in chosen
    ]


def category_breakdown(conn: sqlite3.Connection, since: int, top: int | None = None) -> list[dict]:
    rows = conn.execute(
        "SELECT category, COUNT(*) AS n FROM query_log WHERE action = 'blocked' AND ts >= ? "
        "GROUP BY category ORDER BY n DESC",
        (since,),
    ).fetchall()
    total = sum(row["n"] for row in rows)
    chosen = rows if top is None else [row for row in rows if row["category"] != "other"][:top]
    items = [{**category_view(row["category"]), "blocks": row["n"]} for row in chosen]
    remainder = total - sum(item["blocks"] for item in items)
    if top is not None and remainder > 0:
        items.append({**category_view("other"), "blocks": remainder})
    return [{**item, "pct": _pct(item["blocks"], total)} for item in items]


def _boundaries(now: int, range_key: str, tz: tzinfo | None) -> list[int]:
    """Bucket edges: 7 local calendar days (23/24/25 h each) or 24 local clock hours."""
    if range_key == "7d":
        return day_starts(now, 7, tz)
    last = hour_start(now, tz)
    return [last - 3600 * i for i in range(23, -2, -1)]


def timeseries(conn: sqlite3.Connection, now: int, range_key: str, tz: tzinfo | None = None) -> dict:
    edges = _boundaries(now, range_key, tz)
    starts, ends = edges[:-1], edges[1:]
    # CASE text is built from integer indexes only; every boundary is a bound parameter.
    bucket = "CASE " + " ".join(f"WHEN ts < ? THEN {i}" for i in range(len(ends))) + " END"
    rows = conn.execute(
        f"SELECT {bucket} AS b, COUNT(*) AS total, SUM(action = 'blocked') AS blocked, "
        f"{_MEASURED_MS} AS avg_ms, {_MEASURED_CACHE} AS cache_rate "
        "FROM query_log WHERE ts >= ? AND ts <= ? GROUP BY b",
        (*ends, starts[0], now),
    ).fetchall()
    by_bucket = {row["b"]: row for row in rows}
    samples = {
        row["b"]: bindstats.estimates(row["hits"], row["lookups"], row["upstream_ms"])
        for row in conn.execute(
            f"SELECT {bucket} AS b, SUM(cache_hits) AS hits, SUM(cache_hits + cache_misses) AS lookups, "
            "SUM(upstream_ms) AS upstream_ms FROM bind_stats WHERE ts >= ? AND ts <= ? GROUP BY b",
            (*ends, starts[0], now),
        )
    }

    def series(pick: Callable[[sqlite3.Row], float | None], empty: float | None = 0) -> list[float | None]:
        return [pick(by_bucket[i]) if i in by_bucket else empty for i in range(len(starts))]

    def latency(index: int) -> tuple[float | None, float | None]:
        """named's sampled counters for this bucket, else the measured rows; gaps where nothing is known."""
        sampled = samples.get(index, (None, None))
        if sampled[1] is not None:
            return sampled
        row = by_bucket.get(index)
        return (row["avg_ms"], row["cache_rate"]) if row is not None else (None, None)

    per_bucket = [latency(i) for i in range(len(starts))]
    label_format = "%a %d" if range_key == "7d" else "%H:00"
    return {
        "labels": [to_local(ts, tz).strftime(label_format) for ts in starts],
        "starts": starts,
        "bucket_seconds": 86_400 if range_key == "7d" else 3600,
        "allowed": series(lambda r: r["total"] - r["blocked"]),
        "blocked": series(lambda r: r["blocked"]),
        "avg_ms": [_rounded(ms, 2) for ms, _cache in per_bucket],
        "cache_rate": [_rounded(cache, 1, 100) for _ms, cache in per_bucket],
    }


def range_kpis(conn: sqlite3.Connection, since: int, now: int) -> dict:
    row = conn.execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(action = 'blocked'), 0) AS blocked, "
        f"{_MEASURED_MS} AS avg_ms, COUNT(DISTINCT client_ip) AS clients, "
        "COUNT(DISTINCT domain) AS domains, "
        f"{_MEASURED_CACHE} AS cache_rate "
        "FROM query_log WHERE ts >= ? AND ts <= ?",
        (since, now),
    ).fetchone()
    avg_ms, cache_rate = _latency_and_cache(conn, since, now, row["avg_ms"], row["cache_rate"])
    return {
        "total": row["total"],
        "blocked": row["blocked"],
        "block_rate": _pct(row["blocked"], row["total"]),
        "avg_ms": _rounded(avg_ms, 2),
        "clients": row["clients"],
        "domains": row["domains"],
        "cache_rate": _rounded(cache_rate, 1, 100),
    }


def qtype_breakdown(conn: sqlite3.Connection, since: int) -> list[dict]:
    return rows_to_dicts(conn.execute(
        "SELECT qtype AS type, COUNT(*) AS count FROM query_log WHERE ts >= ? "
        "GROUP BY qtype ORDER BY count DESC",
        (since,),
    ))


def source_breakdown(conn: sqlite3.Connection, since: int) -> list[dict]:
    found = {
        row["source"]: row["n"]
        for row in conn.execute(
            "SELECT source, COUNT(*) AS n FROM query_log WHERE action = 'blocked' AND ts >= ? "
            "GROUP BY source",
            (since,),
        )
    }
    return [{"key": key, "label": label, "count": found.get(key, 0)} for key, label in SOURCE_LABELS.items()]


def top_domains(conn: sqlite3.Connection, since: int, action: str, limit: int = 8) -> list[dict]:
    rows = rows_to_dicts(conn.execute(
        "SELECT domain, COUNT(*) AS count, MAX(category) AS category FROM query_log "
        "WHERE ts >= ? AND action = ? GROUP BY domain ORDER BY count DESC LIMIT ?",
        (since, action, limit),
    ))
    return [{**row, "category": category_view(row["category"]) if row["category"] else None} for row in rows]


def top_clients(conn: sqlite3.Connection, since: int, hostnames: Mapping[str, str], limit: int = 8) -> list[dict]:
    rows = rows_to_dicts(conn.execute(
        "SELECT client_ip, COUNT(*) AS count, COALESCE(SUM(action = 'blocked'), 0) AS blocked "
        "FROM query_log WHERE ts >= ? GROUP BY client_ip ORDER BY count DESC LIMIT ?",
        (since, limit),
    ))
    return [{**row, "hostname": hostnames.get(row["client_ip"])} for row in rows]

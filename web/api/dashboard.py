"""Dashboard, analytics, system status and threat-log endpoints."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from datetime import tzinfo

from flask import current_app, request

from dnscore.bind import statschannel
from dnscore.catalog import CATEGORY_BY_KEY, SEVERITIES, SOURCE_LABELS, category_view
from dnscore.errors import ValidationError
from dnscore.repositories import audit, clients, querylog, stats
from dnscore.repositories.querylog import ThreatFilter
from dnscore.services.status import system_status
from dnscore.timeutil import get_zone, local_midnight, now_ts, range_start
from dnscore.validators import validate_choice, validate_ip

from ..auth import admin_required, login_required, require_user
from ..cache import TTLCache
from ..state import app_state, get_db
from . import bp
from .common import json_body, ok, query_int

RECENT_THREATS = 4
TOP_CATEGORIES = 5
ANALYTICS_TTL = 20
STATS_CHANNEL_TTL = 10


def _status(conn: sqlite3.Connection, now: int) -> dict:
    state = app_state()
    # A simulator thread that is alive but keeps failing counts as not running (DEGRADED card).
    healthy = state.simulator.healthy if state.simulator is not None else None
    return system_status(conn, mode=state.config.mode, started_at=state.started_at, now=now,
                         zone=state.config.zone, engine_running=healthy, bind=state.config.bind)


def _summary(conn: sqlite3.Connection, now: int, tz: tzinfo | None) -> dict:
    """bind mode: BIND's log has no per-query cache data, so show named's own cache-hit ratio instead."""
    summary = stats.summary(conn, now, tz=tz)
    if app_state().config.mode != "bind" or summary["cache_hit_rate"] is not None:
        return summary
    url = app_state().config.bind.stats_url
    cache = current_app.extensions.setdefault("sentinel_stats_channel", TTLCache(STATS_CHANNEL_TTL))
    return {**summary, "cache_hit_rate": cache.get_or_compute(url, lambda: statschannel.cache_hit_rate(url))}


def _optional_choice(value: str | None, choices: Iterable[str], field: str, label: str) -> str | None:
    return validate_choice(value, choices, field, label) if value else None


def _zone() -> tzinfo | None:
    return get_zone(app_state().config.timezone)


def _analytics_cache() -> TTLCache:
    return current_app.extensions.setdefault("sentinel_analytics_cache", TTLCache(ANALYTICS_TTL))


@bp.get("/dashboard")
@login_required
def dashboard():
    conn, now, tz = get_db(), now_ts(), _zone()
    return ok({
        "summary": _summary(conn, now, tz),
        "threats": stats.recent_threats(conn, now, limit=RECENT_THREATS),
        "categories": stats.category_breakdown(conn, local_midnight(now, tz), top=TOP_CATEGORIES),
        "status": _status(conn, now),
        "traffic": stats.timeseries(conn, now, "24h", tz=tz),
    })


@bp.get("/analytics")
@login_required
def analytics():
    range_key = validate_choice(request.args.get("range", "24h"), ("24h", "7d"), "range", "Range")
    # The 7-day aggregates scan the whole log (~1 s on 170k rows); share them for a few seconds.
    return ok(_analytics_cache().get_or_compute(range_key, lambda: _analytics_payload(range_key)))


def _analytics_payload(range_key: str) -> dict:
    conn, now, tz = get_db(), now_ts(), _zone()
    since = range_start(range_key, now)
    return {
        "range": range_key,
        "kpis": stats.range_kpis(conn, since, now),
        "traffic": stats.timeseries(conn, now, range_key, tz=tz),
        "qtypes": stats.qtype_breakdown(conn, since),
        "categories": stats.category_breakdown(conn, since),
        "sources": stats.source_breakdown(conn, since),
        "top_domains": stats.top_domains(conn, since, "allowed"),
        "top_blocked": stats.top_domains(conn, since, "blocked"),
        "top_clients": stats.top_clients(conn, since, clients.device_names(conn)),
    }


@bp.get("/status")
@login_required
def status():
    return ok(_status(get_db(), now_ts()))


@bp.get("/threats")
@login_required
def threats():
    conn, now = get_db(), now_ts()
    args = request.args
    range_key = validate_choice(args.get("range", "24h"), ("1h", "24h", "7d"), "range", "Range")
    flt = ThreatFilter(
        since=range_start(range_key, now),
        text=(args.get("q") or "").strip()[:100],
        severity=_optional_choice(args.get("severity"), SEVERITIES, "severity", "Severity"),
        category=_optional_choice(args.get("category"), CATEGORY_BY_KEY, "category", "Category"),
        source=_optional_choice(args.get("source"), SOURCE_LABELS, "source", "Source"),
    )
    page = query_int("page", 1, 1, 100_000)
    per_page = query_int("per_page", 25, 1, 100)
    rows, total = querylog.search_threats(conn, flt, page=page, per_page=per_page)
    names = clients.device_names(conn)
    items = [
        {**row, "category": category_view(row["category"]), "source_label": SOURCE_LABELS.get(row["source"], ""),
         "client_name": names.get(row["client_ip"])}
        for row in rows
    ]
    return ok(items, meta={
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": max(1, -(-total // per_page)),
        "severity_counts": querylog.severity_counts(conn, flt.since),
    })


def _client_range() -> str:
    return validate_choice(request.args.get("range", "24h"), ("24h", "7d"), "range", "Range")


@bp.get("/clients")
@login_required
def client_list():
    """Every device that used the DNS server in the range, with its totals."""
    conn, now = get_db(), now_ts()
    range_key = _client_range()
    return ok({"range": range_key,
               **clients.overview(conn, range_start(range_key, now), clients.device_names(conn))})


@bp.get("/clients/detail")
@login_required
def client_detail():
    """One device's traffic report (?ip=...)."""
    conn, now = get_db(), now_ts()
    range_key = _client_range()
    ip = validate_ip(request.args.get("ip") or "", field="ip")
    return ok({"range": range_key, **clients.detail(
        conn, ip, since=range_start(range_key, now), now=now, range_key=range_key, tz=_zone(),
        hostnames=clients.device_names(conn))})


@bp.put("/clients/name")
@admin_required
def name_client():
    """Give a device (client IP) a readable name; an empty name removes it."""
    data = json_body()
    ip = validate_ip(data.get("ip") or "", field="ip")
    name = " ".join(str(data.get("name") or "").split())
    if len(name) > clients.NAME_MAX:
        raise ValidationError(f"Use at most {clients.NAME_MAX} characters", "name")
    conn = get_db()
    clients.set_device_name(conn, ip, name)
    _analytics_cache().clear()  # top clients show the new name at once
    audit.record(conn, require_user().username, "device.name", f"{ip} = {name or '(removed)'}", now=now_ts())
    return ok({"ip": ip, "name": name or None})

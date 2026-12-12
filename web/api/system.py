"""Server settings, DNSSEC, the query tester and system information."""
from __future__ import annotations

import platform

from flask import current_app, request

from dnscore import __version__
from dnscore.bind import dnssec
from dnscore.repositories import records, settings
from dnscore.services import changes, resolver
from dnscore.timeutil import humanize_duration, now_ts

from ..auth import admin_required, login_required, require_user
from ..security import RateLimited
from ..state import app_state, get_db
from . import bp
from .common import change_context, json_body, ok


@bp.get("/settings")
@login_required
def get_settings():
    return ok(settings.get_many(get_db(), changes.SETTINGS_KEYS))


@bp.put("/settings")
@admin_required
def update_settings():
    return ok(changes.update_settings(change_context(), json_body()))


@bp.get("/protection")
@login_required
def get_protection():
    """The master switch: is Sentinel blocking anything right now?"""
    return ok(settings.protection(get_db()))


@bp.put("/protection")
@admin_required
def set_protection():
    """Turn all blocking off ({"enabled": false}) or back on, for every device at once."""
    return ok(changes.set_protection(change_context(), json_body()))


def _dnssec_view() -> dict:
    conn, cfg = get_db(), app_state().config
    zone = records.require_zone(conn, cfg.zone)
    if cfg.mode == "demo":
        state = {**(settings.get(conn, "dnssec") or {}), "simulated": True}
    else:  # what named really serves: keys, signature window and DS from DNSKEY / RRSIG answers
        state = dnssec.cached_state(cfg.bind, cfg.zone)
    return {**state, "zone": zone["name"], "serial": zone["serial"]}


@bp.get("/dnssec")
@login_required
def dnssec_state():
    return ok(_dnssec_view())


@bp.post("/dnssec/sign")
@admin_required
def dnssec_sign():
    changes.sign_zone(change_context())
    return ok(_dnssec_view())


@bp.post("/query")
@login_required
def query_tester():
    state, conn, now = app_state(), get_db(), now_ts()
    user = require_user()
    wait = state.limiters.query.hit(f"user:{user.id}")
    if wait:
        raise RateLimited(wait, "Too many test queries - wait a moment")
    data = json_body()
    req = resolver.parse_request(data.get("domain"), data.get("type"),
                                 client_ip=request.remote_addr or "127.0.0.1", now=now)
    forwarders = settings.get(conn, "forwarders") or ["1.1.1.1"]
    transport = current_app.config.get("DNS_TRANSPORT", resolver.udp_transport)
    # Only administrators' tests are logged, so read-only users cannot add rows to the threat log;
    # bind mode logs nothing because Sentinel's verdict is not what named answered.
    log = user.is_admin and state.config.mode == "demo"
    result = resolver.run_query(conn, req, mode=state.config.mode, upstream=forwarders[0],
                                timeout=state.config.upstream_timeout, transport=transport, log=log,
                                bind=state.config.bind)
    return ok(result)


@bp.get("/lookup")
@login_required
def lookup():
    """Real IP addresses of a name (asked upstream, past the firewall) and Sentinel's verdict on it."""
    state, conn = app_state(), get_db()
    user = require_user()
    wait = state.limiters.query.hit(f"user:{user.id}")
    if wait:
        raise RateLimited(wait, "Too many lookups - wait a moment")
    forwarders = settings.get(conn, "forwarders") or ["1.1.1.1"]
    transport = current_app.config.get("DNS_TRANSPORT", resolver.udp_transport)
    return ok(resolver.lookup_addresses(conn, request.args.get("domain"), upstream=forwarders[0],
                                        timeout=state.config.upstream_timeout, transport=transport))


@bp.get("/system")
@login_required
def system_info():
    state, conn, now = app_state(), get_db(), now_ts()
    info = {
        "mode": state.config.mode,
        "version": __version__,
        "started_at": state.started_at,
        "uptime": humanize_duration(now - state.started_at),
        "query_log_rows": conn.execute("SELECT COUNT(*) FROM query_log").fetchone()[0],
        "zone": state.config.zone,
        "reverse_zone": state.config.reverse_zone,
    }
    if require_user().is_admin:  # host details are for administrators only
        db_path = state.config.db_path
        info = {**info, "python": platform.python_version(),
                "db_size_bytes": db_path.stat().st_size if db_path.exists() else 0}
    return ok(info)

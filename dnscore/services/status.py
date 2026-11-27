"""System status cards for the dashboard: DNS engine, ML detector, threat feeds and DNSSEC."""
from __future__ import annotations

import sqlite3
import threading

import dns.exception
import dns.message
import dns.query

from .. import __version__
from ..bind import dnssec
from ..catalog import FEED_CATEGORIES
from ..config import BindLayout
from ..ml import MODEL_NAME
from ..repositories import settings
from ..timeutil import humanize_duration

FEED_MAX_AGE = 24 * 3600
PROBE_CACHE_SECONDS = 10
_probe_cache: dict[str, tuple[float, bool]] = {}
_probe_lock = threading.Lock()


def probe_bind(zone: str, timeout: float = 1.0, *, server: str = "127.0.0.1", port: int = 53) -> bool:
    """Any DNS answer from named (even REFUSED) proves it runs - no rndc key or fork needed."""
    try:
        dns.query.udp(dns.message.make_query(zone, "SOA"), server, port=port, timeout=timeout)
    except (dns.exception.DNSException, OSError):
        return False
    return True


def reset_probe_cache() -> None:
    with _probe_lock:
        _probe_cache.clear()


def _bind_running(layout: BindLayout, zone: str, now: float) -> bool:
    key = f"{layout.server}#{layout.port}/{zone}"
    with _probe_lock:
        cached = _probe_cache.get(key)
    if cached is not None and now - cached[0] < PROBE_CACHE_SECONDS:
        return cached[1]
    alive = probe_bind(zone, server=layout.server, port=layout.port)
    with _probe_lock:
        _probe_cache[key] = (now, alive)
    return alive


def _card(key: str, title: str, state: str, tone: str, detail: str) -> dict:
    return {"key": key, "title": title, "state": state, "tone": tone, "ok": tone == "green", "detail": detail}


def _engine_card(mode: str, zone: str, started_at: int, now: int, engine_running: bool | None,
                 layout: BindLayout) -> dict:
    uptime = humanize_duration(now - started_at)
    if mode == "demo":
        if engine_running is False:
            return _card("engine", "DNS ENGINE", "DEGRADED", "amber", "Traffic simulator stopped - see the server log")
        return _card("engine", "DNS ENGINE", "ONLINE", "green", f"Simulated BIND 9 · up {uptime}")
    if _bind_running(layout, zone, now):
        return _card("engine", "DNS ENGINE", "ONLINE", "green", f"BIND 9 (named) · panel up {uptime}")
    return _card("engine", "DNS ENGINE", "OFFLINE", "red", f"named is not answering on {layout.server}:{layout.port}")


def _ml_card(conn: sqlite3.Connection) -> dict:
    threshold = float(settings.get(conn, "ml_threshold"))
    row = conn.execute("SELECT enabled FROM categories WHERE key = 'ml'").fetchone()
    detail = f"{MODEL_NAME} · threshold {threshold:.2f}"
    if row is not None and row["enabled"]:
        return _card("ml", "ML DETECTOR", "ACTIVE", "green", detail)
    return _card("ml", "ML DETECTOR", "MONITOR", "amber", f"{detail} · auto-block off")


def _feeds_card(conn: sqlite3.Connection, now: int) -> dict:
    placeholders = ",".join("?" * len(FEED_CATEGORIES))
    row = conn.execute(
        "SELECT COUNT(*) AS n, MAX(last_synced_at) AS last FROM categories "
        f"WHERE enabled = 1 AND key IN ({placeholders})",
        FEED_CATEGORIES,
    ).fetchone()
    if not row["last"]:
        return _card("feeds", "THREAT FEEDS", "NOT SYNCED", "amber", f"{row['n']} feeds enabled")
    age = now - row["last"]
    detail = f"{row['n']} feeds · synced {humanize_duration(age)} ago"
    if age > FEED_MAX_AGE:
        return _card("feeds", "THREAT FEEDS", "OUTDATED", "amber", detail)
    return _card("feeds", "THREAT FEEDS", "SYNCED", "green", detail)


def _signature_card(state: dict, now: int) -> dict:
    remaining = state["expires_at"] - now
    if remaining <= 0:
        return _card("dnssec", "DNSSEC", "EXPIRED", "red", "Signatures expired - re-sign the zone")
    return _card("dnssec", "DNSSEC", "SIGNED", "green",
                 f"KSK {state['ksk_tag']} · expires in {humanize_duration(remaining)}")


def _dnssec_card(conn: sqlite3.Connection, mode: str, now: int, layout: BindLayout, zone: str) -> dict:
    if mode == "demo":
        state = settings.get(conn, "dnssec") or {}
        if not state.get("enabled"):
            return _card("dnssec", "DNSSEC", "UNSIGNED", "amber", "Zone signing is disabled")
        return _signature_card(state, now)
    live = dnssec.cached_state(layout, zone)  # DNSKEY / RRSIG straight from named
    if live["enabled"] is None:
        return _card("dnssec", "DNSSEC", "UNKNOWN", "amber", "named did not answer the DNSKEY query")
    if not live["enabled"]:
        return _card("dnssec", "DNSSEC", "UNSIGNED", "amber", "named serves the zone without signatures")
    return _signature_card(live, now)


def system_status(conn: sqlite3.Connection, *, mode: str, started_at: int, now: int,
                  zone: str = "lab.local", engine_running: bool | None = None,
                  bind: BindLayout = BindLayout()) -> dict:
    cards = [
        _engine_card(mode, zone, started_at, now, engine_running, bind),
        _ml_card(conn),
        _feeds_card(conn, now),
        _dnssec_card(conn, mode, now, bind, zone),
    ]
    return {
        "overall": "active" if cards[0]["state"] in ("ONLINE", "DEGRADED") else "offline",
        "mode": mode,
        "version": __version__,
        "server_time": now,
        "cards": cards,
    }

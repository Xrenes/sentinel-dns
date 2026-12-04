"""bind mode: named's resolver counters, sampled every minute by dnscore.bind.statschannel.StatsSampler."""
from __future__ import annotations

import sqlite3


def add_sample(conn: sqlite3.Connection, ts: int, *, cache_hits: int, cache_misses: int, upstream: int,
               upstream_ms: float) -> None:
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO bind_stats (ts, cache_hits, cache_misses, upstream, upstream_ms) "
            "VALUES (?, ?, ?, ?, ?)",
            (ts, cache_hits, cache_misses, upstream, round(upstream_ms, 3)),
        )


def prune(conn: sqlite3.Connection, before_ts: int) -> int:
    with conn:
        return conn.execute("DELETE FROM bind_stats WHERE ts < ?", (before_ts,)).rowcount


def estimates(hits: int | None, lookups: int | None, upstream_ms: float | None) -> tuple[float | None, float | None]:
    """(average response ms, cache hit ratio 0-1) from summed samples; (None, None) without cache lookups.

    A cache hit is answered in about a millisecond, so the time clients waited is about the time named
    spent waiting for upstream servers, spread over every lookup that consulted the cache.
    """
    if not lookups:
        return None, None
    return (upstream_ms or 0.0) / lookups, (hits or 0) / lookups


def window(conn: sqlite3.Connection, start: int, end: int) -> tuple[float | None, float | None]:
    """estimates() for the samples taken in [start, end]."""
    row = conn.execute(
        "SELECT SUM(cache_hits), SUM(cache_hits + cache_misses), SUM(upstream_ms) FROM bind_stats "
        "WHERE ts >= ? AND ts <= ?",
        (start, end),
    ).fetchone()
    return estimates(row[0], row[1], row[2])

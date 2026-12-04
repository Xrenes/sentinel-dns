"""bind mode: BIND's own statistics from its JSON statistics channel (statistics-channels in options.conf).

BIND's query log carries no latency or cache information, so the dashboard takes both from named's
resolver counters instead:

* cache hit rate = lookups answered from the cache / all lookups that consulted the cache;
* response time (estimate) = time named waited for upstream servers / lookups that consulted the cache.
  A cache hit is answered in about a millisecond; upstream round trips come from BIND's QryRTT
  histogram, each bucket counted at its midpoint. Checked against client-measured latency (80 uncached
  real names, 2026-11-28): 301 ms estimated vs 363 ms measured; the histogram leaves out retries and
  timeouts, so the estimate errs low.

StatsSampler stores how much these counters grew every minute (table bind_stats), so the dashboard and
the analytics charts get today's and per-hour values. Until the first sample exists the dashboard reads
the cache hit rate straight from named (cache_hit_rate).
"""
from __future__ import annotations

import json
import logging
import sqlite3
import time
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime

from ..repositories import bindstats

logger = logging.getLogger(__name__)

TIMEOUT = 1.0
INTERNAL_VIEW = "_bind"  # BIND's built-in view for CHAOS-class data, not client traffic
SAMPLE_EVERY = 60  # seconds between two readings of named's counters
RTT_BUCKETS = (  # BIND's upstream round-trip histogram: (counter, milliseconds one answer counts as)
    ("QryRTT10", 5.0),  # under 10 ms
    ("QryRTT100", 55.0),  # 10-100 ms
    ("QryRTT500", 300.0),  # 100-500 ms
    ("QryRTT800", 650.0),  # 500-800 ms
    ("QryRTT1600", 1200.0),  # 800-1600 ms
    ("QryRTT1600+", 2400.0),  # over 1600 ms
)


@dataclass(frozen=True)
class Counters:
    """named's cumulative resolver counters over all client views."""
    cache_hits: int = 0
    cache_misses: int = 0
    rtt: tuple[int, ...] = (0,) * len(RTT_BUCKETS)

    @property
    def upstream(self) -> int:
        return sum(self.rtt)

    @property
    def upstream_ms(self) -> float:
        return sum(count * ms for count, (_name, ms) in zip(self.rtt, RTT_BUCKETS))

    def since(self, earlier: Counters) -> Counters:
        """Growth since an earlier reading. A counter that went down means named restarted or rebuilt its
        views (a device rule added or removed), so everything counted now is new."""
        pairs = [(self.cache_hits, earlier.cache_hits), (self.cache_misses, earlier.cache_misses),
                 *zip(self.rtt, earlier.rtt)]
        if any(now < before for now, before in pairs):
            return self
        return Counters(self.cache_hits - earlier.cache_hits, self.cache_misses - earlier.cache_misses,
                        tuple(now - before for now, before in zip(self.rtt, earlier.rtt)))


@dataclass(frozen=True)
class ServerInfo:
    version: str  # e.g. "9.18.39"
    boot_time: int  # when named started (Unix time)


def _fetch(stats_url: str, timeout: float) -> Mapping | None:
    try:
        with urllib.request.urlopen(f"{stats_url.rstrip('/')}/server", timeout=timeout) as response:
            stats = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError) as error:  # URLError is an OSError; bad JSON is a ValueError
        logger.debug("BIND statistics channel unavailable at %s: %s", stats_url, error)
        return None
    return stats if isinstance(stats, Mapping) else None


def _client_views(stats: Mapping) -> Iterator[Mapping]:
    for name, view in (stats.get("views") or {}).items():
        if name != INTERNAL_VIEW and isinstance(view, Mapping):
            yield view


def counters(stats: Mapping) -> Counters:
    hits = misses = 0
    rtt = [0] * len(RTT_BUCKETS)
    for view in _client_views(stats):
        resolver = view.get("resolver") or {}
        cache = resolver.get("cachestats") or {}
        hits += int(cache.get("QueryHits") or 0)
        misses += int(cache.get("QueryMisses") or 0)
        counts = resolver.get("stats") or {}
        for index, (name, _ms) in enumerate(RTT_BUCKETS):
            rtt[index] += int(counts.get(name) or 0)
    return Counters(hits, misses, tuple(rtt))


def read_counters(stats_url: str, timeout: float = TIMEOUT) -> Counters | None:
    """named's counters now, or None when BIND or its statistics channel is unavailable."""
    stats = _fetch(stats_url, timeout)
    if stats is None:
        return None
    try:
        return counters(stats)
    except (TypeError, ValueError, AttributeError):
        logger.debug("Unexpected BIND statistics format at %s", stats_url)
        return None


def cache_hit_rate(stats_url: str, timeout: float = TIMEOUT) -> float | None:
    """Percentage of cache lookups answered from the cache since named started, or None when unknown."""
    current = read_counters(stats_url, timeout)
    if current is None:
        return None
    _ms, ratio = bindstats.estimates(current.cache_hits, current.cache_hits + current.cache_misses, 0.0)
    return None if ratio is None else round(ratio * 100, 1)


def _timestamp(text: object) -> int | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def server_info(stats_url: str, timeout: float = TIMEOUT) -> ServerInfo | None:
    """named's version and start time, or None when unknown."""
    stats = _fetch(stats_url, timeout)
    boot = None if stats is None else _timestamp(stats.get("boot-time"))
    if boot is None:
        return None
    version = str(stats.get("version") or "9").split("-", 1)[0]
    return ServerInfo(version=version, boot_time=boot)


class StatsSampler:
    """Every SAMPLE_EVERY seconds, store how much named's cache and upstream counters grew (bind mode).

    Called from the log ingestor's loop with its database connection. The first reading after start-up is
    only the baseline: what named counted before belongs to earlier minutes.
    """

    def __init__(self, stats_url: str, *, every: float = SAMPLE_EVERY,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
                 read: Callable[[str], Counters | None] = read_counters) -> None:
        self._url = stats_url
        self._every = every
        self._clock = clock
        self._wall = wall
        self._read = read
        self._last: Counters | None = None
        self._next_at: float | None = None

    def __call__(self, conn: sqlite3.Connection) -> bool:
        """Take a sample when one is due; True when a row was stored."""
        now = self._clock()
        if self._next_at is not None and now < self._next_at:
            return False
        self._next_at = now + self._every
        current = self._read(self._url)
        if current is None:  # named is down: keep the last reading
            return False
        previous, self._last = self._last, current
        if previous is None:
            return False
        grown = current.since(previous)
        if not (grown.cache_hits or grown.cache_misses or grown.upstream):
            return False
        bindstats.add_sample(conn, int(self._wall()), cache_hits=grown.cache_hits, cache_misses=grown.cache_misses,
                             upstream=grown.upstream, upstream_ms=grown.upstream_ms)
        return True

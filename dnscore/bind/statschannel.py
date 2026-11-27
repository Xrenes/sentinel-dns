"""bind mode: BIND's own cache statistics from its JSON statistics channel (statistics-channels in options.conf).

BIND's query log carries no latency or cache information, so the dashboard's cache-hit card uses the
resolver counters instead: answers served from cache / all answers that consulted the cache, since named
started.
"""
from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Mapping

logger = logging.getLogger(__name__)

TIMEOUT = 1.0
INTERNAL_VIEW = "_bind"  # BIND's built-in view for CHAOS-class data, not client traffic


def _hit_rate(stats: Mapping) -> float | None:
    hits = misses = 0
    for name, view in (stats.get("views") or {}).items():
        if name == INTERNAL_VIEW or not isinstance(view, Mapping):
            continue
        cache = (view.get("resolver") or {}).get("cachestats") or {}
        hits += int(cache.get("QueryHits") or 0)
        misses += int(cache.get("QueryMisses") or 0)
    total = hits + misses
    return round(hits / total * 100, 1) if total else None


def cache_hit_rate(stats_url: str, timeout: float = TIMEOUT) -> float | None:
    """Percentage of cache lookups answered from the cache, or None when BIND or the counters are unavailable."""
    try:
        with urllib.request.urlopen(f"{stats_url.rstrip('/')}/server", timeout=timeout) as response:
            stats = json.loads(response.read().decode("utf-8"))
        return _hit_rate(stats) if isinstance(stats, Mapping) else None
    except (OSError, ValueError) as error:  # URLError is an OSError; bad JSON is a ValueError
        logger.debug("BIND statistics channel unavailable at %s: %s", stats_url, error)
        return None

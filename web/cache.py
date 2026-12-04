"""Tiny thread-safe time-to-live cache for expensive, shared read-only API payloads."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Hashable
from typing import Any


class TTLCache:
    def __init__(self, ttl: float) -> None:
        self._ttl = ttl
        self._items: dict[Hashable, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get_or_compute(self, key: Hashable, compute: Callable[[], Any], now: float | None = None) -> Any:
        current = time.monotonic() if now is None else now
        with self._lock:
            hit = self._items.get(key)
        if hit is not None and current - hit[0] < self._ttl:
            return hit[1]
        value = compute()  # computed outside the lock so slow queries do not serialize readers
        with self._lock:
            self._items[key] = (current, value)
        return value

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

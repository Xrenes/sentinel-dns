"""Demo traffic: history backfill at start-up and a background thread for live queries."""
from __future__ import annotations

import logging
import random
import sqlite3
import threading
from pathlib import Path

from .. import db
from ..repositories import policies, querylog, settings
from ..timeutil import now_ts
from .traffic import EventFactory, generate_events

logger = logging.getLogger(__name__)

DAILY_TOTAL = 26_000
HISTORY_DAYS = 7
BATCH_SIZE = 5000
SNAPSHOT_TTL = 5
HISTORY_MARK = "demo_history_until"  # end of the last backfill, so a quiet tail is never generated twice
UNHEALTHY_AFTER = 3  # consecutive failed ticks before the dashboard shows the engine as degraded
LOG_EVERY = 60  # while ticks keep failing, repeat the stack trace only every LOG_EVERY failures


def make_factory(conn: sqlite3.Connection, rng: random.Random) -> EventFactory:
    custom = tuple(rule["domain"] for rule in policies.list_rules(conn) if rule["action"] == "block")
    return EventFactory(
        rng,
        policies.load_snapshot(conn),
        anonymize=bool(settings.get(conn, "anonymize_clients")),
        custom_domains=custom,
    )


def backfill(conn: sqlite3.Connection, *, now: int, rng: random.Random,
             daily_total: int = DAILY_TOTAL, days: int = HISTORY_DAYS) -> int:
    """Fill the gap between the newest logged query or the previous backfill (or `days` ago) and now."""
    earliest = now - days * 86_400
    last = querylog.last_event_ts(conn)
    covered = settings.get(conn, HISTORY_MARK)
    start = max(earliest, earliest if last is None else last + 1, covered or earliest)
    if now - start < 60:
        return 0
    factory = make_factory(conn, rng)
    inserted, batch = 0, []
    for event in generate_events(factory, rng, start, now, daily_total):
        batch.append(event.as_row())
        if len(batch) >= BATCH_SIZE:
            inserted += querylog.insert_rows(conn, batch)
            batch = []
    inserted += querylog.insert_rows(conn, batch)
    settings.put(conn, HISTORY_MARK, now)
    return inserted


class TrafficSimulator:
    """Generates live demo queries every `interval` seconds on its own DB connection."""

    def __init__(self, db_path: Path, *, interval: float = 1.0, daily_total: int = DAILY_TOTAL,
                 seed: int | None = None) -> None:
        self._db_path = db_path
        self._interval = interval
        self._daily_total = daily_total
        self._rng = random.Random(seed)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._cursor: int | None = None
        self._factory: EventFactory | None = None
        self._refreshed = 0
        self._failures = 0

    def tick(self, conn: sqlite3.Connection, now: int) -> int:
        if self._factory is None or now - self._refreshed >= SNAPSHOT_TTL:
            self._factory = make_factory(conn, self._rng)
            self._refreshed = now
        if self._cursor is None:
            self._cursor = now
            return 0
        if now <= self._cursor:
            return 0
        rows = [e.as_row() for e in generate_events(self._factory, self._rng, self._cursor, now, self._daily_total)]
        inserted = querylog.insert_rows(conn, rows)
        self._cursor = now  # only once the rows are stored, so a failed window is retried
        return inserted

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def healthy(self) -> bool:
        """Running and not stuck failing; the dashboard shows the engine as DEGRADED otherwise."""
        return self.running and self._failures < UNHEALTHY_AFTER

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sentinel-simulator", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def _safe_tick(self, conn: sqlite3.Connection) -> None:
        try:
            self.tick(conn, now_ts())
        except Exception:  # never let one bad tick silently kill the thread
            self._failures += 1
            if self._failures == 1 or self._failures % LOG_EVERY == 0:
                logger.exception("Demo traffic simulator tick failed (%s in a row); retrying", self._failures)
            return
        self._failures = 0

    def _run(self) -> None:
        conn = db.connect(self._db_path)
        try:
            self._safe_tick(conn)
            while not self._stop.wait(self._interval):
                self._safe_tick(conn)
        finally:
            conn.close()

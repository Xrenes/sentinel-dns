"""Periodic housekeeping that runs in every mode (not only with the demo simulator):
enforce the retention setting on the query log and BIND's statistics samples, expire old login events and
dead sessions."""
from __future__ import annotations

import logging
import sqlite3
import threading
from pathlib import Path

from .. import db
from ..repositories import bindstats, querylog, sessions, settings, users
from ..timeutil import now_ts

logger = logging.getLogger(__name__)

LOGIN_EVENT_DAYS = 30
INTERVAL_SECONDS = 600
FIRST_RUN_DELAY = 5


def run_maintenance(conn: sqlite3.Connection, now: int) -> dict[str, int]:
    retention_days = int(settings.get(conn, "retention_days") or 7)
    return {
        "queries": querylog.prune(conn, now - retention_days * 86_400),
        "bind_stats": bindstats.prune(conn, now - retention_days * 86_400),
        "logins": users.prune_logins(conn, now - LOGIN_EVENT_DAYS * 86_400),
        "sessions": sessions.prune(conn, now),
    }


class MaintenanceWorker:
    """Daemon thread running run_maintenance() shortly after start-up and then every 10 minutes."""

    def __init__(self, db_path: Path, *, interval: float = INTERVAL_SECONDS,
                 first_delay: float = FIRST_RUN_DELAY) -> None:
        self._db_path = db_path
        self._interval = interval
        self._first_delay = first_delay
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sentinel-maintenance", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def _run_once(self) -> None:
        conn = db.connect(self._db_path)
        try:
            removed = run_maintenance(conn, now_ts())
        finally:
            conn.close()
        if any(removed.values()):
            logger.info("Maintenance removed %s", removed)

    def _run(self) -> None:
        delay = self._first_delay
        while not self._stop.wait(delay):
            delay = self._interval
            try:
                self._run_once()
            except Exception:  # keep the worker alive; the next run may succeed
                logger.exception("Maintenance run failed; retrying in %ss", self._interval)

"""Application state and per-request database connections."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Protocol

from flask import current_app, g

from dnscore import db
from dnscore.bind.sync import BindSync
from dnscore.config import Config
from dnscore.demo.simulator import TrafficSimulator
from dnscore.services.changes import Publisher
from dnscore.services.maintenance import MaintenanceWorker

from .security import Limiters


class Worker(Protocol):
    """A background thread owned by the app (e.g. the BIND log ingestor in bind mode)."""

    @property
    def running(self) -> bool: ...

    def start(self) -> None: ...

    def stop(self, timeout: float = 2.0) -> None: ...


@dataclass(frozen=True)
class AppState:
    config: Config
    started_at: int
    limiters: Limiters
    simulator: TrafficSimulator | None = None
    maintenance: MaintenanceWorker | None = None
    ingestor: Worker | None = None
    bind: Publisher | None = None  # tests inject a fake; bind mode otherwise builds a BindSync on demand


def app_state() -> AppState:
    return current_app.extensions["sentinel"]


def bind_sync() -> Publisher | None:
    """bind mode: the object that publishes changes to BIND. None in demo mode (only the database changes)."""
    state = app_state()
    if state.config.mode != "bind":
        return None
    return state.bind if state.bind is not None else BindSync(state.config.bind)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = db.connect(app_state().config.db_path)
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

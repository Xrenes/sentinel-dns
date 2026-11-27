"""Demo traffic generator: daily curve, sampling, backfill, live ticks and retention pruning."""
import dataclasses
import random
import sqlite3
import threading
import time

import pytest

from dnscore.demo import simulator
from dnscore.demo.traffic import diurnal_factor, poisson
from dnscore.repositories import querylog, users
from dnscore.services import maintenance


def test_diurnal_curve_averages_to_one():
    average = sum(diurnal_factor(minute / 60) for minute in range(1440)) / 1440
    assert average == pytest.approx(1.0, abs=1e-6)
    assert diurnal_factor(4) < 0.5 < 1.0 < diurnal_factor(20.5)


def test_poisson_sampling():
    rng = random.Random(3)
    samples = [poisson(rng, 12) for _ in range(4000)]
    assert sum(samples) / len(samples) == pytest.approx(12, rel=0.05)
    assert poisson(rng, 0) == 0
    assert poisson(rng, 100) > 50


def test_backfill_creates_history_once(conn):
    now = int(time.time())
    inserted = simulator.backfill(conn, now=now, rng=random.Random(1), daily_total=2000, days=2)
    assert 2500 < inserted < 6000
    assert simulator.backfill(conn, now=now, rng=random.Random(1), daily_total=2000, days=2) == 0
    blocked = conn.execute("SELECT COUNT(*) FROM query_log WHERE action = 'blocked'").fetchone()[0]
    assert 0.12 < blocked / inserted < 0.40


def test_simulator_tick_generates_traffic(conn, config):
    sim = simulator.TrafficSimulator(config.db_path, seed=5, daily_total=864_000)
    now = int(time.time())
    assert sim.tick(conn, now) == 0
    assert sim.tick(conn, now + 600) > 100


def test_maintenance_enforces_retention(conn):
    now = int(time.time())
    old = (now - 40 * 86_400, "192.168.56.101", "old.example.com", "A", "allowed", "NOERROR", 1, 1.0,
           None, None, None, None)
    querylog.insert_rows(conn, [old])
    users.record_login(conn, "admin", "127.0.0.1", True, now - 60 * 86_400)
    removed = maintenance.run_maintenance(conn, now)
    assert removed["queries"] == 1 and removed["logins"] == 1


def test_simulator_survives_unexpected_errors(config, monkeypatch, caplog):
    sim = simulator.TrafficSimulator(config.db_path, interval=0.02, daily_total=864_000)
    monkeypatch.setattr(sim, "tick", lambda conn, now: (_ for _ in ()).throw(RuntimeError("boom")))
    sim.start()
    time.sleep(0.2)
    assert sim.running
    sim.stop()
    assert "boom" in caplog.text


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def _maintenance_threads():
    return sum(thread.name == "sentinel-maintenance" for thread in threading.enumerate())


def test_maintenance_worker_prunes_in_background(conn, config, caplog):
    caplog.set_level("INFO", logger="dnscore.services.maintenance")
    now = int(time.time())
    old = (now - 40 * 86_400, "192.168.56.101", "old.example.com", "A", "allowed", "NOERROR", 1, 1.0,
           None, None, None, None)
    querylog.insert_rows(conn, [old])
    remaining = lambda: conn.execute("SELECT COUNT(*) FROM query_log WHERE domain = 'old.example.com'").fetchone()[0]
    worker = maintenance.MaintenanceWorker(config.db_path, interval=0.05, first_delay=0.01)
    before = _maintenance_threads()
    worker.start()
    worker.start()  # already running: no second thread
    assert worker.running and _maintenance_threads() == before + 1
    assert _wait_for(lambda: remaining() == 0)
    worker.stop()
    assert not worker.running
    assert "Maintenance removed" in caplog.text


def test_failed_tick_keeps_its_window_for_the_next_tick(conn, config, monkeypatch):
    sim = simulator.TrafficSimulator(config.db_path, seed=5, daily_total=864_000)
    now = int(time.time())
    sim.tick(conn, now)

    def locked(*_args):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(querylog, "insert_rows", locked)
    with pytest.raises(sqlite3.OperationalError):
        sim.tick(conn, now + 300)
    monkeypatch.undo()
    assert sim.tick(conn, now + 600) > 0
    first = conn.execute("SELECT MIN(ts) FROM query_log").fetchone()[0]
    assert now <= first < now + 300  # the failed window was generated, not skipped


def test_simulator_reports_unhealthy_while_ticks_keep_failing(config, monkeypatch):
    sim = simulator.TrafficSimulator(config.db_path, interval=0.01, daily_total=864_000)
    monkeypatch.setattr(sim, "tick", lambda conn, now: (_ for _ in ()).throw(RuntimeError("boom")))
    sim.start()
    try:
        assert _wait_for(lambda: not sim.healthy)
        assert sim.running
        monkeypatch.setattr(sim, "tick", lambda conn, now: 0)
        assert _wait_for(lambda: sim.healthy)
    finally:
        sim.stop()


def test_dashboard_shows_a_failing_simulator_as_degraded(app, admin):
    class FailingSimulator:
        running, healthy = True, False

    app.extensions["sentinel"] = dataclasses.replace(app.extensions["sentinel"], simulator=FailingSimulator())
    cards = admin.get("/api/status").get_json()["data"]["cards"]
    assert next(card for card in cards if card["key"] == "engine")["state"] == "DEGRADED"


def test_maintenance_worker_survives_errors(config, monkeypatch, caplog):
    monkeypatch.setattr(maintenance, "run_maintenance", lambda conn, now: (_ for _ in ()).throw(RuntimeError("disk full")))
    worker = maintenance.MaintenanceWorker(config.db_path, interval=0.02, first_delay=0.01)
    worker.start()
    assert _wait_for(lambda: caplog.text.count("Maintenance run failed") >= 2)
    assert worker.running
    worker.stop()
    assert not worker.running

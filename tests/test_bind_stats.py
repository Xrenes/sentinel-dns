"""bind-mode statistics: averages over measured rows only, and BIND's own cache-hit ratio."""
import io
import json
import time
from pathlib import Path

import pytest

from dnscore.bind import statschannel
from dnscore.config import Config
from dnscore.repositories import querylog, stats
from web import create_app

FIXTURES = Path(__file__).with_name("fixtures")


def demo_row(ts: int, ms: float, cached: int) -> tuple:
    return (ts, "192.168.56.101", "a.example", "A", "allowed", "NOERROR", cached, ms, None, None, None, None)


def bind_row(ts: int) -> tuple:
    return (ts, "192.168.56.9", "b.example", "A", "allowed", "NOERROR", 0, 0.0, None, None, None, None)


def test_rows_from_bind_logs_do_not_drag_the_averages(conn):
    now = int(time.time())
    querylog.insert_rows(conn, [demo_row(now, 4.0, 1), demo_row(now, 2.0, 0)])
    with conn:
        querylog.add_logged_query(conn, bind_row(now))
    summary = stats.summary(conn, now)
    assert summary["queries_today"] == 3
    assert summary["avg_response_ms"] == 3.0 and summary["cache_hit_rate"] == 50.0
    kpis = stats.range_kpis(conn, now - 3600, now)
    assert kpis["avg_ms"] == 3.0 and kpis["cache_rate"] == 50.0


def test_only_bind_rows_mean_latency_and_cache_are_unknown(conn):
    now = int(time.time())
    with conn:
        querylog.add_logged_query(conn, bind_row(now))
        querylog.add_logged_query(conn, bind_row(now))
    summary = stats.summary(conn, now)
    assert summary["queries_today"] == 2
    assert summary["avg_response_ms"] is None and summary["cache_hit_rate"] is None
    kpis = stats.range_kpis(conn, now - 3600, now)
    assert kpis["avg_ms"] is None and kpis["cache_rate"] is None
    traffic = stats.timeseries(conn, now, "24h")
    assert traffic["allowed"][-1] == 2
    assert traffic["avg_ms"][-1] is None and traffic["cache_rate"][-1] is None


def test_empty_day_has_unknown_latency(conn):
    summary = stats.summary(conn, int(time.time()))
    assert summary["avg_response_ms"] is None and summary["cache_hit_rate"] is None


def test_cache_hit_rate_from_the_statistics_channel(monkeypatch):
    payload = json.loads((FIXTURES / "bind-9.20-stats-views.json").read_text(encoding="utf-8"))
    payload["views"]["lan"]["resolver"]["cachestats"].update(QueryHits=3, QueryMisses=1)
    payload["views"]["_bind"]["resolver"]["cachestats"].update(QueryHits=0, QueryMisses=50)  # BIND's own view
    requested = []

    def fake_urlopen(url, timeout):
        requested.append(url)
        return io.BytesIO(json.dumps(payload).encode("utf-8"))

    monkeypatch.setattr(statschannel.urllib.request, "urlopen", fake_urlopen)
    assert statschannel.cache_hit_rate("http://127.0.0.1:8053/json/v1") == 75.0
    assert requested == ["http://127.0.0.1:8053/json/v1/server"]


@pytest.mark.parametrize("failure", [OSError("connection refused"), ValueError("bad json")])
def test_unreachable_statistics_channel_is_unknown(monkeypatch, failure):
    def broken(url, timeout):
        raise failure

    monkeypatch.setattr(statschannel.urllib.request, "urlopen", broken)
    assert statschannel.cache_hit_rate("http://127.0.0.1:8053/json/v1") is None


def test_bind_dashboard_shows_binds_own_cache_ratio(tmp_path, monkeypatch):
    from conftest import ADMIN_PASSWORD, login

    cfg = Config(mode="bind", db_path=tmp_path / "bind.db", secret_key="b" * 40, simulate=False, seed_history=False,
                 background_jobs=False, admin_password=ADMIN_PASSWORD)
    monkeypatch.setattr(statschannel, "cache_hit_rate", lambda url, timeout=1.0: 87.5)
    client = create_app(cfg).test_client()
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    summary = client.get("/api/dashboard").get_json()["data"]["summary"]
    assert summary["cache_hit_rate"] == 87.5 and summary["avg_response_ms"] is None

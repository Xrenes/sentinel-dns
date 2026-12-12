"""bind-mode statistics: averages over measured rows, BIND's own cache-hit ratio and its sampled counters."""
import io
import json
import time
from pathlib import Path

import pytest

from dnscore.bind import statschannel
from dnscore.config import Config
from dnscore.repositories import bindstats, querylog, stats
from dnscore.services import maintenance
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


def server_stats() -> dict:
    return json.loads((FIXTURES / "bind-9.20-stats-server.json").read_text(encoding="utf-8"))


def test_counters_sum_client_views_and_the_rtt_histogram():
    payload = server_stats()  # _default: 7 hits, 12 misses, 11 upstream answers under 10 ms
    payload["views"]["_bind"]["resolver"]["cachestats"].update(QueryHits=99, QueryMisses=99)  # not client traffic
    found = statschannel.counters(payload)
    assert (found.cache_hits, found.cache_misses, found.upstream) == (7, 12, 11)
    assert found.upstream_ms == pytest.approx(11 * 5.0)


def test_counter_growth_and_restart():
    earlier = statschannel.Counters(4, 5, (1, 1, 0, 0, 0, 0))
    later = statschannel.Counters(10, 5, (1, 3, 0, 0, 0, 1))
    assert later.since(earlier) == statschannel.Counters(6, 0, (0, 2, 0, 0, 0, 1))
    restarted = statschannel.Counters(2, 1, (0, 1, 0, 0, 0, 0))  # named restarted: counters start again
    assert restarted.since(later) == restarted


def test_server_info_reads_version_and_start_time(monkeypatch):
    monkeypatch.setattr(statschannel.urllib.request, "urlopen",
                        lambda url, timeout: io.BytesIO(json.dumps(server_stats()).encode("utf-8")))
    info = statschannel.server_info("http://127.0.0.1:8053/json/v1")
    assert info == statschannel.ServerInfo("9.20.24", 1_792_922_229)  # 2026-10-25T09:57:09Z
    monkeypatch.setattr(statschannel.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(b"{}"))
    assert statschannel.server_info("http://127.0.0.1:8053/json/v1") is None


def test_sampler_stores_growth_once_a_minute(conn):
    readings = iter([
        statschannel.Counters(100, 50, (40, 10, 0, 0, 0, 0)),  # baseline: counted before Sentinel started
        statschannel.Counters(130, 60, (45, 15, 0, 0, 0, 0)),
        statschannel.Counters(130, 60, (45, 15, 0, 0, 0, 0)),  # quiet minute: nothing stored
        None,  # named down
        statschannel.Counters(3, 1, (1, 0, 0, 0, 0, 0)),  # named restarted
    ])
    clock = {"now": 0.0}
    sampler = statschannel.StatsSampler("http://stats", clock=lambda: clock["now"], wall=lambda: 1_000 + clock["now"],
                                        read=lambda url: next(readings))
    stored = []
    for at in (0, 30, 60, 120, 180, 240):
        clock["now"] = at
        stored.append(sampler(conn))
    assert stored == [False, False, True, False, False, True]
    rows = [tuple(row) for row in conn.execute("SELECT * FROM bind_stats ORDER BY ts")]
    assert rows == [(1_060, 30, 10, 10, pytest.approx(5 * 5.0 + 5 * 55.0)), (1_240, 3, 1, 1, pytest.approx(5.0))]


def test_bind_samples_give_latency_and_cache_and_win_over_measured_rows(conn):
    now = int(time.time())
    querylog.insert_rows(conn, [demo_row(now, 40.0, 0)])  # a Query Tester measurement
    bindstats.add_sample(conn, now, cache_hits=30, cache_misses=10, upstream=10, upstream_ms=316.0)
    summary = stats.summary(conn, now)
    assert summary["avg_response_ms"] == 7.9 and summary["cache_hit_rate"] == 75.0  # 316 ms / 40 lookups
    kpis = stats.range_kpis(conn, now - 3600, now)
    assert kpis["avg_ms"] == 7.9 and kpis["cache_rate"] == 75.0
    traffic = stats.timeseries(conn, now, "24h")
    assert traffic["avg_ms"][-1] == 7.9 and traffic["cache_rate"][-1] == 75.0
    assert traffic["avg_ms"][0] is None and traffic["cache_rate"][0] is None  # no data 23 hours ago


def test_maintenance_prunes_old_bind_samples(conn):
    now = int(time.time())
    bindstats.add_sample(conn, now - 40 * 86_400, cache_hits=1, cache_misses=1, upstream=1, upstream_ms=3.2)
    bindstats.add_sample(conn, now, cache_hits=1, cache_misses=1, upstream=1, upstream_ms=3.2)
    assert maintenance.run_maintenance(conn, now)["bind_stats"] == 1
    assert conn.execute("SELECT COUNT(*) FROM bind_stats").fetchone()[0] == 1


def test_bind_dashboard_shows_binds_own_cache_ratio(tmp_path, monkeypatch):
    from conftest import ADMIN_PASSWORD, login

    cfg = Config(mode="bind", db_path=tmp_path / "bind.db", secret_key="b" * 40, simulate=False, seed_history=False,
                 background_jobs=False, admin_password=ADMIN_PASSWORD)
    monkeypatch.setattr(statschannel, "cache_hit_rate", lambda url, timeout=1.0: 87.5)
    client = create_app(cfg).test_client()
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    summary = client.get("/api/dashboard").get_json()["data"]["summary"]
    assert summary["cache_hit_rate"] == 87.5 and summary["avg_response_ms"] is None

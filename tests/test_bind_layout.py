"""BIND integration groundwork: layout settings, the query_log.measured migration and recent queries."""
import pytest

from dnscore import db
from dnscore.config import BindLayout, load_config
from dnscore.repositories import querylog

OLD_QUERY_LOG = (
    "CREATE TABLE query_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, client_ip TEXT NOT NULL, "
    "domain TEXT NOT NULL, qtype TEXT NOT NULL, action TEXT NOT NULL, rcode TEXT NOT NULL, "
    "cached INTEGER NOT NULL DEFAULT 0, response_ms REAL NOT NULL, category TEXT, source TEXT, severity TEXT, "
    "confidence REAL)"
)


def env(tmp_path, **extra):
    return {"SENTINEL_INSTANCE_DIR": str(tmp_path), "SENTINEL_SECRET_KEY": "k" * 40, **extra}


def test_bind_layout_defaults_and_overrides(tmp_path):
    assert load_config(env(tmp_path)).bind == BindLayout()
    assert BindLayout().rpz_feeds_zone == "rpz-feeds.local"
    layout = load_config(env(tmp_path, SENTINEL_BIND_ZONE_DIR=str(tmp_path / "zones"), SENTINEL_BIND_PORT="5300",
                             SENTINEL_RNDC_CONF=str(tmp_path / "rndc.conf"),
                             SENTINEL_RPZ_FEEDS_ZONE="Feeds.Example.")).bind
    assert layout.zone_path("lab.local") == tmp_path / "zones" / "db.lab.local"
    assert layout.port == 5300
    assert layout.rndc_conf == tmp_path / "rndc.conf"
    assert layout.rpz_feeds_zone == "feeds.example"


@pytest.mark.parametrize("name, value", [
    ("SENTINEL_BIND_PORT", "0"), ("SENTINEL_BIND_PORT", "dns"), ("SENTINEL_BIND_SERVER", "named.lab.local"),
])
def test_bind_layout_rejects_bad_values(tmp_path, name, value):
    with pytest.raises(ValueError, match=name):
        load_config(env(tmp_path, **{name: value}))


def test_old_databases_gain_the_measured_column(tmp_path):
    conn = db.connect(tmp_path / "old.db")
    conn.execute(OLD_QUERY_LOG)
    conn.execute("INSERT INTO query_log (ts, client_ip, domain, qtype, action, rcode, response_ms) "
                 "VALUES (1, '10.0.0.1', 'a.example', 'A', 'allowed', 'NOERROR', 1.5)")
    conn.commit()
    db.init_schema(conn)
    assert conn.execute("SELECT measured FROM query_log").fetchone()[0] == 1
    conn.close()


def test_recent_queries_newest_first_and_follow(conn):
    rows = [(i, "192.168.56.101", f"site{i}.example", "A", "blocked" if i % 2 else "allowed", "NOERROR", 0, 1.0,
             None, None, None, None) for i in range(1, 6)]
    querylog.insert_rows(conn, rows)
    latest = querylog.recent(conn, limit=3)
    assert [row["domain"] for row in latest] == ["site5.example", "site4.example", "site3.example"]
    assert {row["action"] for row in querylog.recent(conn, limit=10, blocked_only=True)} == {"blocked"}
    assert querylog.recent(conn, limit=10, after_id=latest[0]["id"]) == []
    assert [row["domain"] for row in querylog.recent(conn, limit=10, after_id=latest[1]["id"])] == ["site5.example"]

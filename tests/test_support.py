"""Configuration loading, privacy helpers, status cards and the simulator thread."""
import time

import pytest

from dnscore.config import Config, load_config
from dnscore.demo.simulator import TrafficSimulator
from dnscore.privacy import anonymize_ip
from dnscore.repositories import settings
from dnscore.services import status
from dnscore.timeutil import humanize_duration


def test_load_config_creates_and_reuses_secret_key(tmp_path):
    env = {"SENTINEL_INSTANCE_DIR": str(tmp_path), "SENTINEL_MODE": "bind", "SENTINEL_PORT": "9000"}
    first = load_config(env)
    assert (tmp_path / "secret_key").exists()
    assert load_config(env).secret_key == first.secret_key
    assert (first.mode, first.port, first.simulate, first.seed_history) == ("bind", 9000, False, False)
    assert first.db_path == tmp_path / "sentinel.db"


def test_environment_overrides(tmp_path):
    key = "k" * 40
    cfg = load_config({
        "SENTINEL_INSTANCE_DIR": str(tmp_path), "SENTINEL_SECRET_KEY": key,
        "SENTINEL_SECURE_COOKIES": "yes", "SENTINEL_SIMULATE": "0", "SENTINEL_BACKGROUND_JOBS": "0",
    })
    assert (cfg.secret_key, cfg.secure_cookies, cfg.simulate, cfg.background_jobs) == (key, True, False, False)
    assert not (tmp_path / "secret_key").exists()


@pytest.mark.parametrize("env", [
    {"SENTINEL_SECRET_KEY": "too-short"},
    {"SENTINEL_ADMIN_PASSWORD": "short"},
    {"SENTINEL_ADMIN_PASSWORD": "my-admin-password"},
    {"SENTINEL_TZ": "Mars/Olympus_Mons"},
])
def test_environment_is_validated(tmp_path, env):
    with pytest.raises(ValueError):
        load_config({"SENTINEL_INSTANCE_DIR": str(tmp_path), **env})


def test_config_rejects_invalid_values():
    with pytest.raises(ValueError):
        Config(mode="cloud", secret_key="x")
    with pytest.raises(ValueError):
        Config(secret_key="")


@pytest.mark.parametrize("ip, expected", [
    ("192.168.56.101", "192.168.56.0"), ("fd00:56::20", "fd00:56::"), ("garbage", "0.0.0.0"),
])
def test_anonymize_ip(ip, expected):
    assert anonymize_ip(ip) == expected


def test_humanize_duration():
    assert [humanize_duration(s) for s in (5, 125, 7300, 200_000)] == ["5s", "2m 5s", "2h 1m", "2d 7h"]


def cards(conn, now, mode="demo", engine_running=None):
    result = status.system_status(conn, mode=mode, started_at=now - 60, now=now, zone="lab.local",
                                  engine_running=engine_running)
    return result, {card["key"]: card for card in result["cards"]}


@pytest.fixture(autouse=True)
def no_statistics_channel(monkeypatch):
    """Never reach a real named's statistics channel from these tests (a VM or WSL may run one)."""
    monkeypatch.setattr(status.statschannel, "server_info", lambda url, timeout=1.0: None)


@pytest.fixture
def probe(monkeypatch):
    status.reset_probe_cache()
    answers = []
    monkeypatch.setattr(status, "probe_bind",
                        lambda zone, timeout=1.0, **_target: answers.append(zone) or answers[0] != "down")
    yield answers
    status.reset_probe_cache()


def test_engine_card_shows_nameds_version_and_uptime(conn, monkeypatch):
    status.reset_probe_cache()
    monkeypatch.setattr(status, "probe_bind", lambda zone, timeout=1.0, **_target: True)
    monkeypatch.setattr(status.statschannel, "server_info",
                        lambda url, timeout=1.0: status.statschannel.ServerInfo("9.18.39", 1_000 - 7_300))
    _, by_key = cards(conn, 1_000, mode="bind")
    assert by_key["engine"]["detail"] == "BIND 9.18.39 (named) · up 2h 1m"
    status.reset_probe_cache()
    monkeypatch.setattr(status.statschannel, "server_info", lambda url, timeout=1.0: None)  # channel unavailable
    _, by_key = cards(conn, 1_000, mode="bind")
    assert by_key["engine"]["detail"] == "BIND 9 (named) · panel up 1m 0s"
    status.reset_probe_cache()


def test_bind_mode_engine_follows_the_dns_probe(conn, monkeypatch):
    status.reset_probe_cache()
    monkeypatch.setattr(status, "probe_bind", lambda zone, timeout=1.0, **_target: False)
    result, by_key = cards(conn, 1_000, mode="bind")
    assert result["overall"] == "offline" and by_key["engine"]["state"] == "OFFLINE"
    status.reset_probe_cache()
    monkeypatch.setattr(status, "probe_bind", lambda zone, timeout=1.0, **_target: True)
    assert cards(conn, 1_000, mode="bind")[0]["overall"] == "active"
    status.reset_probe_cache()


def test_probe_result_is_cached(conn, probe):
    for now in (1_000, 1_005, 1_009):
        cards(conn, now, mode="bind")
    assert len(probe) == 1
    cards(conn, 1_011, mode="bind")
    assert len(probe) == 2


def test_demo_engine_degraded_when_simulator_died(conn):
    _, by_key = cards(conn, 1_000, engine_running=False)
    assert by_key["engine"]["state"] == "DEGRADED"


@pytest.mark.parametrize("live, expected", [
    ({"enabled": None, "simulated": False}, "UNKNOWN"),
    ({"enabled": False, "simulated": False}, "UNSIGNED"),
    ({"enabled": True, "simulated": False, "ksk_tag": 4242, "expires_at": 10_000}, "SIGNED"),
])
def test_bind_mode_dnssec_card_reads_named(conn, probe, monkeypatch, live, expected):
    monkeypatch.setattr(status.dnssec, "cached_state", lambda layout, zone: live)
    assert cards(conn, 1_000, mode="bind")[1]["dnssec"]["state"] == expected


def test_dnssec_card_states(conn):
    now = int(time.time())
    settings.put(conn, "dnssec", {"enabled": False})
    _, by_key = cards(conn, now)
    assert by_key["dnssec"]["state"] == "UNSIGNED"
    settings.put(conn, "dnssec", {"enabled": True, "expires_at": now - 1, "ksk_tag": 1})
    assert cards(conn, now)[1]["dnssec"]["state"] == "EXPIRED"


def test_feed_card_states(conn):
    now = int(time.time())
    with conn:
        conn.execute("UPDATE categories SET last_synced_at = ?", (now - 3 * 86_400,))
    assert cards(conn, now)[1]["feeds"]["state"] == "OUTDATED"
    with conn:
        conn.execute("UPDATE categories SET last_synced_at = NULL")
    assert cards(conn, now)[1]["feeds"]["state"] == "NOT SYNCED"


def test_simulator_thread_starts_and_stops(config, app):
    simulator = TrafficSimulator(config.db_path, interval=0.05, daily_total=864_000)
    simulator.start()
    assert simulator.running
    simulator.start()  # second start is a no-op
    simulator.stop()
    assert not simulator.running


def test_default_acl_trusts_every_private_lan():
    acl = settings.DEFAULTS["acl"]
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"):
        assert network in acl
    assert "0.0.0.0/0" not in acl and "::/0" not in acl


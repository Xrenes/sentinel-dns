"""dnsctl: the terminal front-end over the same core as the dashboard."""
import dataclasses
import getpass
import subprocess
import sys

import pytest
from click.testing import CliRunner

from cli import dnsctl
from dnscore.bind.ops import BindError
from dnscore.repositories import querylog

ACTOR = f"cli:{getpass.getuser()}"


class FakeBind:
    """Stands in for dnscore.bind.sync.BindSync (tested on its own and live against named)."""

    def __init__(self, fail: str | None = None) -> None:
        self.events: list[str] = []
        self.fail = fail

    def _event(self, name: str, stage: str) -> None:
        self.events.append(name)
        if self.fail == stage:
            raise BindError(stage, f"BIND said no ({stage})")

    def check_zone_text(self, zone, text):
        self._event(f"check {zone}", "check")

    def publish_zone(self, conn, cfg, zone, **_options):
        self._event(f"zone {zone}", "reload")
        return True

    def publish_rpz(self, conn, cfg, *, now, force=False, **_options):
        self._event("rpz", "reload")
        return 3

    def publish_config(self, conn, cfg, **_options):
        self._event("config", "reload")
        return True

    def publish_devices(self, conn, cfg, *, now, **_options):
        self._event("devices", "reload")
        return 1

    def publish_all(self, conn, cfg, *, now, reload=True):
        self._event(f"all reload={reload}", "reload")
        return {"config_changed": True, "zones_changed": [cfg.zone], "rpz_names": 3}

    def check_all(self, cfg):
        self._event("check-all", "check")
        return ["named-checkconf: OK", "zone lab.local/IN: loaded serial 1\nOK"]

    def sign(self, zone):
        self._event(f"sign {zone}", "reload")


@pytest.fixture
def run(conn, config):
    def invoke(*args: str, bind: FakeBind | None = None, mode: str = "demo"):
        session = dnsctl.Session(cfg=dataclasses.replace(config, mode=mode), conn=conn, bind=bind)
        return CliRunner().invoke(dnsctl.cli, list(args), obj=session)

    return invoke


def test_record_lifecycle_in_demo_mode(run, conn):
    added = run("record", "add", "A", "cli-host", "192.168.56.88", "--ttl", "600")
    assert added.exit_code == 0, added.output
    assert "Added A cli-host" in added.output
    listing = run("record", "list", "--type", "A")
    assert "cli-host" in listing.output and "192.168.56.88" in listing.output
    record_id = next(line.split()[0] for line in listing.output.splitlines() if "cli-host" in line)
    assert run("record", "edit", record_id, "--value", "192.168.56.89").exit_code == 0
    assert "192.168.56.89" in run("record", "list").output
    assert run("record", "del", record_id, "--yes").exit_code == 0
    assert "cli-host" not in run("record", "list").output
    actors = {row[0] for row in conn.execute("SELECT username FROM audit_log WHERE action LIKE 'record.%'")}
    assert actors == {ACTOR}


def test_bind_mode_publishes_through_bind(run):
    bind = FakeBind()
    result = run("record", "add", "A", "cli-host", "192.168.56.88", bind=bind, mode="bind")
    assert result.exit_code == 0, result.output
    assert bind.events == ["check lab.local", "zone lab.local"]


def test_bind_errors_exit_with_code_2_and_invalid_input_with_1(run):
    rejected = run("record", "add", "A", "cli-host", "192.168.56.88", bind=FakeBind(fail="check"), mode="bind")
    assert rejected.exit_code == 2 and "BIND said no" in rejected.output
    invalid = run("record", "add", "A", "cli-host", "not-an-ip")
    assert invalid.exit_code == 1 and "not a valid IP address" in invalid.output
    missing = run("record", "del", "999999", "--yes")
    assert missing.exit_code == 1 and "does not exist" in missing.output


def test_firewall_rules_and_categories(run):
    assert run("block", "add", "Bad.Example.com", "--category", "malware", "--note", "lab test").exit_code == 0
    assert run("block", "allow", "googletagmanager.com", "--replace").exit_code == 0
    rules = run("block", "list").output
    assert "bad.example.com" in rules and "block" in rules and "malware" in rules
    assert run("block", "del", "bad.example.com").exit_code == 0
    assert "bad.example.com" not in run("block", "list").output
    assert run("block", "del", "never-listed.example").exit_code == 1
    assert run("blocklist", "disable", "social").exit_code == 0
    categories = run("blocklist", "list").output
    assert any(line.startswith("social") and "off" in line for line in categories.splitlines())
    assert "Synced" in run("blocklist", "update").output


def test_device_rules_from_the_terminal(run):
    bind = FakeBind()
    added = run("block", "add", "youtube.com", "--device", "192.168.56.50", "--category", "social",
                bind=bind, mode="bind")
    assert added.exit_code == 0 and "192.168.56.50/32" in added.output
    listing = run("block", "list").output
    assert any("youtube.com" in line and "192.168.56.50/32" in line for line in listing.splitlines())
    assert run("block", "del", "youtube.com", "--device", "192.168.56.99").exit_code == 1
    assert run("block", "del", "youtube.com", "--device", "192.168.56.50", bind=bind, mode="bind").exit_code == 0
    assert "youtube.com" not in run("block", "list").output
    assert run("block", "add", "youtube.com", "--device", "nonsense").exit_code == 1
    assert bind.events == ["devices", "devices"]


def test_firewall_changes_republish_the_response_policy_zone(run):
    bind = FakeBind()
    assert run("block", "add", "bad.example.com", bind=bind, mode="bind").exit_code == 0
    assert run("blocklist", "update", bind=bind, mode="bind").exit_code == 0
    assert bind.events == ["rpz", "rpz"]


def test_dnssec_status_and_sign(run):
    status = run("dnssec", "status")
    assert status.exit_code == 0 and "SIGNED" in status.output and "KSK" in status.output
    bind = FakeBind()
    assert run("dnssec", "sign", bind=bind, mode="bind").exit_code == 0
    assert bind.events == ["sign lab.local"]


def test_query_tester_answers_local_names_and_blocks_threats(run):
    local = run("test", "www.lab.local")
    assert local.exit_code == 0 and "RESOLVED" in local.output and "192.168.56.20" in local.output
    blocked = run("test", "phishing-bank.net", "--type", "A")
    assert "BLOCKED" in blocked.output and "phishing" in blocked.output.lower()


def test_status_stats_and_logs(run, conn):
    assert "DNS ENGINE" in run("status").output
    rows = [(i, "192.168.56.101", f"site{i}.example", "A", "blocked" if i % 2 else "allowed", "NOERROR", 0, 1.0,
             "malware" if i % 2 else None, "feed" if i % 2 else None, "high" if i % 2 else None, None)
            for i in range(1, 5)]
    querylog.insert_rows(conn, rows)
    stats = run("stats", "--range", "7d")
    assert stats.exit_code == 0 and "Queries" in stats.output
    assert "Queries today" in run("stats").output
    blocked = run("logs", "--blocked", "--limit", "10").output
    assert "site1.example" in blocked and "site2.example" not in blocked


def test_check_and_sync(run):
    demo_check = run("check")
    assert demo_check.exit_code == 0 and "integrity" in demo_check.output.lower()
    assert run("sync").exit_code == 1  # demo mode has no BIND files
    bind = FakeBind()
    assert run("check", bind=bind, mode="bind").exit_code == 0
    synced = run("sync", "--no-reload", bind=bind, mode="bind")
    assert synced.exit_code == 0 and "3" in synced.output
    assert bind.events == ["check-all", "all reload=False"]
    assert run("check", bind=FakeBind(fail="check"), mode="bind").exit_code == 2


def test_module_entry_point_shows_help():
    result = subprocess.run([sys.executable, "-m", "cli.dnsctl", "--help"], capture_output=True, text=True,
                            check=False)
    assert result.returncode == 0
    for command in ("record", "block", "blocklist", "dnssec", "test", "stats", "logs", "check", "sync", "status"):
        assert command in result.stdout


def test_acl_shows_and_sets_the_recursion_networks(run, conn):
    from dnscore.repositories import settings

    assert "10.0.0.0/8" in run("acl").output  # every private network by default
    bind = FakeBind()
    result = run("acl", "192.168.56.0/24", "192.168.137.0/24", bind=bind, mode="bind")
    assert result.exit_code == 0, result.output
    assert "192.168.56.0/24, 192.168.137.0/24" in result.output and bind.events == ["config"]
    assert settings.get(conn, "acl") == ["192.168.56.0/24", "192.168.137.0/24"]
    assert run("acl", "not-a-network").exit_code == 1

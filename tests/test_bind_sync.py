"""Publishing BIND files: validate a candidate, swap it in atomically, reload; never leave a broken file live."""
import dataclasses
import subprocess
from pathlib import Path

import pytest

from dnscore.bind import sync as sync_module
from dnscore.bind.ops import BindError
from dnscore.bind.sync import BindSync
from dnscore.config import BindLayout
from dnscore.repositories import policies, records


class FakeRunner:
    """Stands in for named-checkzone / named-checkconf / rndc and remembers what they were asked to check."""

    def __init__(self, fail: dict[str, str] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self.checked: list[str] = []
        self.fail = fail or {}

    def __call__(self, args, timeout):
        self.calls.append(list(args))
        self.timeouts.append(timeout)
        tool = Path(args[0]).name
        if tool in ("named-checkzone", "named-checkconf"):
            self.checked.append(Path(args[-1]).read_text(encoding="utf-8"))
        if tool in self.fail:
            return subprocess.CompletedProcess(args, 1, "", self.fail[tool])
        return subprocess.CompletedProcess(args, 0, "OK\n", "")


@pytest.fixture
def layout(tmp_path):
    for folder in ("zones", "conf", "keys"):
        (tmp_path / folder).mkdir()
    return BindLayout(conf_dir=tmp_path / "conf", zone_dir=tmp_path / "zones", key_dir=tmp_path / "keys")


@pytest.fixture
def cfg(config, layout):
    return dataclasses.replace(config, mode="bind", bind=layout)


def soa_serial(path: Path) -> int:
    soa = next(line for line in path.read_text(encoding="utf-8").splitlines() if " SOA " in line)
    return int(soa.split()[5])


def test_zone_is_checked_then_swapped_in_then_reloaded(conn, cfg, layout):
    runner = FakeRunner()
    assert BindSync(layout, runner).publish_zone(conn, cfg, "lab.local") is True
    path = layout.zone_path("lab.local")
    assert path.read_text(encoding="utf-8") == records.zone_file(conn, "lab.local", "lab.local")
    assert runner.calls[0][:2] == ["named-checkzone", "lab.local"] and runner.calls[0][2].endswith(".new")
    assert runner.calls[-1] == ["rndc", "reload", "lab.local"]  # no zones.conf yet here, so no view
    assert not path.with_name("db.lab.local.new").exists()


def test_unchanged_zone_is_not_rewritten_or_reloaded_unless_forced(conn, cfg, layout):
    runner = FakeRunner()
    sync = BindSync(layout, runner)
    sync.publish_zone(conn, cfg, "lab.local")
    runner.calls.clear()
    assert sync.publish_zone(conn, cfg, "lab.local") is False
    assert runner.calls == []
    sync.publish_zone(conn, cfg, "lab.local", force=True)
    assert runner.calls == [["rndc", "reload", "lab.local"]]


def test_rejected_zone_leaves_the_live_file_alone(conn, cfg, layout):
    path = layout.zone_path("lab.local")
    path.write_text("previous", encoding="utf-8")
    runner = FakeRunner(fail={"named-checkzone": "zone lab.local/IN: www.lab.local: CNAME and other data"})
    with pytest.raises(BindError) as caught:
        BindSync(layout, runner).publish_zone(conn, cfg, "lab.local")
    assert caught.value.stage == "check" and "CNAME and other data" in str(caught.value)
    assert path.read_text(encoding="utf-8") == "previous"
    assert not path.with_name("db.lab.local.new").exists()
    assert not any(call[0] == "rndc" for call in runner.calls)


def test_failed_reload_keeps_the_new_file_and_reports_it(conn, cfg, layout):
    path = layout.zone_path("lab.local")
    path.write_text("previous", encoding="utf-8")
    runner = FakeRunner(fail={"rndc": "rndc: connect failed: 127.0.0.1#953: connection refused"})
    with pytest.raises(BindError) as caught:
        BindSync(layout, runner).publish_zone(conn, cfg, "lab.local")
    assert caught.value.stage == "reload" and "connection refused" in str(caught.value)
    assert path.read_text(encoding="utf-8") == records.zone_file(conn, "lab.local", "lab.local")
    assert path.with_name("db.lab.local.bak").read_text(encoding="utf-8") == "previous"


def test_candidate_zone_text_can_be_checked_without_touching_files(cfg, layout):
    runner = FakeRunner(fail={"named-checkzone": "bad"})
    with pytest.raises(BindError):
        BindSync(layout, runner).check_zone_text("lab.local", "$TTL 60\n")
    assert runner.checked == ["$TTL 60\n"]
    assert list(layout.zone_dir.iterdir()) == []


def test_rpz_zones_are_rewritten_only_when_their_names_change(conn, cfg, layout):
    runner = FakeRunner()
    sync = BindSync(layout, runner)
    count = sync.publish_rpz(conn, cfg, now=1_000)
    policy, listed = layout.zone_path("rpz.local"), layout.zone_path("rpz-feeds.local")
    assert "free-movies-hd.top" in policy.read_text(encoding="utf-8") and soa_serial(policy) == 1_000
    assert "phishing-bank.net" in listed.read_text(encoding="utf-8") and soa_serial(listed) == 1_000
    assert ["rndc", "reload", "rpz.local"] in runner.calls and ["rndc", "reload", "rpz-feeds.local"] in runner.calls
    runner.calls.clear()
    assert sync.publish_rpz(conn, cfg, now=2_000) == count
    assert runner.calls == []
    policies.create_rule(conn, domain="new-threat.example", action="block", category="malware", note="",
                         username="t", now=1)
    assert sync.publish_rpz(conn, cfg, now=900) == count + 1  # the clock went back: the serial still grows
    assert soa_serial(policy) == 1_001 and soa_serial(listed) == 1_000  # only the rules zone changed
    assert ["rndc", "reload", "rpz-feeds.local"] not in runner.calls


def test_the_large_feeds_zone_gets_a_longer_check_time(conn, cfg, layout):
    runner = FakeRunner()
    BindSync(layout, runner).publish_rpz(conn, cfg, now=1_000)
    rules = runner.calls.index(next(c for c in runner.calls if c[:2] == ["named-checkzone", "rpz.local"]))
    listed = runner.calls.index(next(c for c in runner.calls if c[:2] == ["named-checkzone", "rpz-feeds.local"]))
    assert runner.timeouts[listed] >= 300 > runner.timeouts[rules]


def test_config_is_validated_as_a_whole_before_reconfig(conn, cfg, layout):
    runner = FakeRunner()
    assert BindSync(layout, runner).publish_config(conn, cfg) is True
    assert runner.calls[0][0] == "named-checkconf"
    included = runner.checked[0]
    assert "options.conf.new" in included and "zones.conf.new" in included
    assert runner.calls[-1] == ["rndc", "reconfig"]
    assert (layout.conf_dir / "options.conf").read_text(encoding="utf-8").startswith("// Generated by Sentinel")
    assert 'zone "lab.local"' in (layout.conf_dir / "zones.conf").read_text(encoding="utf-8")
    assert sorted(p.name for p in layout.conf_dir.iterdir()) == ["options.conf", "zones.conf"]


@pytest.mark.skipif(sync_module.fcntl is None, reason="flock exists on Linux, where named and dnsctl run")
def test_a_change_waits_while_another_process_changes_bind(conn, cfg, layout):
    """dnsctl (its own process) and the dashboard flock the configuration folder: one change at a time."""
    import os
    import threading
    import time

    import fcntl

    from dnscore import db

    held = os.open(layout.conf_dir, os.O_RDONLY)  # a separate open file: conflicts like another process would
    fcntl.flock(held, fcntl.LOCK_EX)
    done = threading.Event()

    def publish() -> None:
        own = db.connect(cfg.db_path)
        try:
            BindSync(layout, FakeRunner()).publish_config(own, cfg)
        finally:
            own.close()
            done.set()

    worker = threading.Thread(target=publish)
    worker.start()
    time.sleep(0.3)
    assert not done.is_set() and not (layout.conf_dir / "zones.conf").exists()  # still waiting
    os.close(held)  # the other process is done
    worker.join(10)
    assert done.is_set() and (layout.conf_dir / "zones.conf").exists()
    assert sorted(path.name for path in layout.conf_dir.iterdir()) == ["options.conf", "zones.conf"]  # no lock file


def test_rejected_config_changes_nothing(conn, cfg, layout):
    runner = FakeRunner(fail={"named-checkconf": "options.conf.new:12: unknown option 'bogus'"})
    with pytest.raises(BindError) as caught:
        BindSync(layout, runner).publish_config(conn, cfg)
    assert caught.value.stage == "check"
    assert list(layout.conf_dir.iterdir()) == []


def test_initial_sync_writes_everything_without_reloading(conn, cfg, layout):
    runner = FakeRunner()
    summary = BindSync(layout, runner).publish_all(conn, cfg, now=1_000, reload=False)
    assert summary["rpz_names"] > 0
    for path in (layout.conf_dir / "options.conf", layout.conf_dir / "zones.conf", layout.zone_path("lab.local"),
                 layout.zone_path("56.168.192.in-addr.arpa"), layout.zone_path("rpz.local"),
                 layout.zone_path("rpz-feeds.local")):
        assert path.exists(), path
    assert not any(call[0] == "rndc" for call in runner.calls)
    runner.calls.clear()
    BindSync(layout, runner).publish_all(conn, cfg, now=2_000)
    assert runner.calls == [["rndc", "reload"]]  # nothing changed, but a full sync always reloads once


def test_sign_and_rndc_config_file(layout):
    runner = FakeRunner()
    BindSync(dataclasses.replace(layout, rndc_conf=Path("/etc/test/rndc.conf")), runner).sign("lab.local")
    assert runner.calls == [["rndc", "-c", str(Path("/etc/test/rndc.conf")), "sign", "lab.local"]]


def test_check_all_validates_the_live_files(conn, cfg, layout):
    runner = FakeRunner()
    sync = BindSync(layout, runner)
    sync.publish_all(conn, cfg, now=1_000, reload=False)
    runner.calls.clear()
    report = sync.check_all(cfg)
    assert [call[0] for call in runner.calls] == ["named-checkconf"] + ["named-checkzone"] * 4
    assert len(report) == 5
    failing = BindSync(layout, FakeRunner(fail={"named-checkzone": "zone lab.local/IN: loading failed"}))
    with pytest.raises(BindError):
        failing.check_all(cfg)

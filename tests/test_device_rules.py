"""Per-device rules: block a name for one device (or subnet) only, in the policy engine, BIND's views and the API."""
import dataclasses

import pytest

from dnscore.bind.render import MAIN_VIEW, device_entries, device_view, device_zone, render_zones
from dnscore.bind.sync import BindSync, zone_views
from dnscore.config import BindLayout
from dnscore.errors import ValidationError
from dnscore.policy import PolicySnapshot, evaluate
from dnscore.repositories import policies
from tests.test_bind_sync import FakeRunner

KID = "192.168.56.50/32"


def snapshot(**overrides) -> PolicySnapshot:
    base = dict(enabled=frozenset({"social"}), blocklist={"tiktok.com": "social"}, block_rules={},
                allow_rules=frozenset({"youtube.com"}), local_zones=("lab.local",),
                device_rules={KID: {"youtube.com": "social"}})
    base.update(overrides)
    return PolicySnapshot(**base)


# --- policy engine ---------------------------------------------------------------------------------

def test_device_rule_blocks_only_that_device_even_over_an_allow_rule():
    policy = snapshot()
    blocked = evaluate(policy, "m.youtube.com", client="192.168.56.50")
    assert blocked.blocked and blocked.category == "social" and blocked.matched == "youtube.com"
    assert not evaluate(policy, "m.youtube.com", client="192.168.56.51").blocked
    assert not evaluate(policy, "m.youtube.com").blocked


def test_subnet_rules_cover_every_address_in_it_and_local_zones_stay_reachable():
    policy = snapshot(device_rules={"192.168.56.0/28": {"example.org": "other", "printer.lab.local": "other"}})
    assert evaluate(policy, "example.org", client="192.168.56.9").blocked
    assert not evaluate(policy, "example.org", client="192.168.56.20").blocked
    assert not evaluate(policy, "printer.lab.local", client="192.168.56.9").blocked


def test_unparseable_client_falls_back_to_the_shared_policy():
    assert not evaluate(snapshot(), "youtube.com", client="not-an-ip").blocked
    assert evaluate(snapshot(), "tiktok.com", client="not-an-ip").blocked


# --- BIND configuration ----------------------------------------------------------------------------

@pytest.fixture
def layout(tmp_path):
    for folder in ("zones", "conf", "keys"):
        (tmp_path / folder).mkdir()
    return BindLayout(conf_dir=tmp_path / "conf", zone_dir=tmp_path / "zones", key_dir=tmp_path / "keys")


@pytest.fixture
def cfg(config, layout):
    return dataclasses.replace(config, mode="bind", bind=layout)


def test_without_devices_everyone_is_served_by_the_lab_view(cfg):
    """The lab view exists even without devices, so a device view can come and go without named reloading the
    shared zones (switching between no views and views left the feeds unenforced for seconds, for everyone)."""
    text = render_zones(cfg)
    assert text == render_zones(cfg, []) and text.count("view ") == 1
    assert f'view "{MAIN_VIEW}" {{\n    match-clients {{ any; }};' in text
    assert zone_views(text) == {zone: [MAIN_VIEW] for zone in ("lab.local", "56.168.192.in-addr.arpa", "rpz.local",
                                                                  "rpz-feeds.local")}


def test_each_device_gets_a_view_that_checks_its_own_zone_first(cfg, layout):
    other = "192.168.56.60/32"
    text = render_zones(cfg, [other, "192.168.56.50"])
    assert text.index(f'view "{MAIN_VIEW}"') < text.index(f'view "{device_view(KID)}"')
    assert f"match-clients {{ !{KID}; !{other}; any; }};" in text
    own = device_zone(layout, KID)
    assert f'response-policy {{ zone "{own}"; zone "rpz.local"; zone "rpz-feeds.local"; }}' in text
    assert 'zone "lab.local" { in-view "lab"; };' in text
    views = zone_views(text)
    assert views["lab.local"] == [MAIN_VIEW]
    assert views["rpz.local"] == [MAIN_VIEW, device_view(KID), device_view(other)]
    assert views[own] == [device_view(KID)]


def test_device_names_are_stable_and_valid_dns_labels(layout):
    assert device_view("192.168.56.50") == device_view(KID)
    assert device_view(KID) != device_view("192.168.56.51/32")
    name = device_zone(layout, KID)
    assert name.startswith("dev-") and name.endswith(".rpz.local") and len(name.split(".")[0]) == 14


def add(conn, client, domain, now=1_700_000_000):
    return policies.create_device_rule(conn, client=client, domain=domain, category="social", note="",
                                       username="admin", now=now)


def test_device_zone_holds_only_that_devices_rules(conn):
    add(conn, KID, "youtube.com")
    add(conn, KID, "printer.lab.local")
    add(conn, "192.168.56.60/32", "tiktok.com")
    entries = device_entries(conn, KID)
    assert entries.blocked == ("youtube.com",) and entries.allowed == ()


def test_adding_a_device_adds_its_view_with_a_reconfig(conn, cfg, layout):
    add(conn, KID, "youtube.com")
    runner = FakeRunner()
    assert BindSync(layout, runner).publish_devices(conn, cfg, now=1_700_000_100) == 1
    zone = device_zone(layout, KID)
    assert "youtube.com" in layout.zone_path(zone).read_text(encoding="utf-8")
    assert f'view "{device_view(KID)}"' in (layout.conf_dir / "zones.conf").read_text(encoding="utf-8")
    assert runner.calls[-1] == ["rndc", "reconfig"]  # loads the new view, keeps the loaded lab zones
    assert ["rndc", "reload"] not in runner.calls


def test_another_rule_for_a_known_device_reloads_only_its_zone_in_its_view(conn, cfg, layout):
    add(conn, KID, "youtube.com")
    BindSync(layout, FakeRunner()).publish_devices(conn, cfg, now=1_700_000_100)
    add(conn, KID, "instagram.com")
    runner = FakeRunner()
    BindSync(layout, runner).publish_devices(conn, cfg, now=1_700_000_200)
    zone = device_zone(layout, KID)
    assert runner.calls[-1] == ["rndc", "reload", zone, "IN", device_view(KID)]
    assert ["rndc", "reload"] not in runner.calls


def test_shared_zones_reload_in_every_view_once_views_exist(conn, cfg, layout):
    add(conn, KID, "youtube.com")
    BindSync(layout, FakeRunner()).publish_devices(conn, cfg, now=1_700_000_100)
    policies.create_rule(conn, domain="bad.example.com", action="block", category="other", note="",
                         username="admin", now=1_700_000_150)
    runner = FakeRunner()
    BindSync(layout, runner).publish_rpz(conn, cfg, now=1_700_000_200, feeds=False)
    reloads = [call for call in runner.calls if call[:2] == ["rndc", "reload"]]
    assert reloads == [["rndc", "reload", "rpz.local", "IN", MAIN_VIEW],
                       ["rndc", "reload", "rpz.local", "IN", device_view(KID)]]


def test_removing_the_last_rule_drops_the_view_and_its_zone_file(conn, cfg, layout):
    rule = add(conn, KID, "youtube.com")
    BindSync(layout, FakeRunner()).publish_devices(conn, cfg, now=1_700_000_100)
    zone_file = layout.zone_path(device_zone(layout, KID))
    assert zone_file.exists()
    policies.delete_device_rule(conn, rule["id"])
    runner = FakeRunner()
    BindSync(layout, runner).publish_devices(conn, cfg, now=1_700_000_200)
    text = (layout.conf_dir / "zones.conf").read_text(encoding="utf-8")
    assert f'view "{device_view(KID)}"' not in text and f'view "{MAIN_VIEW}"' in text
    assert not zone_file.exists() and runner.calls[-1] == ["rndc", "reconfig"]


def test_configuration_never_names_a_device_zone_without_its_file(conn, cfg, layout):
    """Seen on the live server: a device rule saved while its zone write failed (overloaded, timed out), then a
    settings change wrote zones.conf with the device's view - named: 'file not found', rule not enforced."""
    add(conn, KID, "youtube.com")
    BindSync(layout, FakeRunner()).publish_devices(conn, cfg, now=1_700_000_100)
    zone = device_zone(layout, KID)
    layout.zone_path(zone).unlink()  # the half-done change: rule in the database, no zone file
    runner = FakeRunner()
    BindSync(layout, runner).publish_config(conn, cfg)  # e.g. a settings change
    assert "youtube.com" in layout.zone_path(zone).read_text(encoding="utf-8")
    assert ["rndc", "reload", zone, "IN", device_view(KID)] in runner.calls  # loaded although the views exist


def test_bind_changes_never_interleave(conn, cfg, layout):
    """Two requests at once (the dashboard has 8 worker threads) publish one after the other, not mixed."""
    import threading
    import time

    running, overlaps = [], []

    class SlowRunner(FakeRunner):
        def __call__(self, args, timeout):
            if running:
                overlaps.append(list(args))
            running.append(1)
            time.sleep(0.02)
            running.pop()
            return super().__call__(args, timeout)

    policies.create_rule(conn, domain="one.example", action="block", category="other", note="", username="admin",
                         now=1_700_000_000)
    sync = BindSync(layout, SlowRunner())
    from dnscore import db
    workers = []
    for offset in range(4):
        def publish(offset=offset):
            own = db.connect(cfg.db_path)
            try:
                sync.publish_rpz(own, cfg, now=1_700_000_100 + offset, feeds=False, force=True)
            finally:
                own.close()
        workers.append(threading.Thread(target=publish))
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
    assert overlaps == []


def test_full_sync_and_check_include_device_zones(conn, cfg, layout):
    add(conn, KID, "youtube.com")
    summary = BindSync(layout, FakeRunner()).publish_all(conn, cfg, now=1_700_000_100, reload=False)
    assert summary["devices"] == 1
    runner = FakeRunner()
    BindSync(layout, runner).check_all(cfg)
    assert any(call[:2] == ["named-checkzone", device_zone(layout, KID)] for call in runner.calls)


def test_signing_names_the_view_when_views_exist(conn, cfg, layout):
    add(conn, KID, "youtube.com")
    BindSync(layout, FakeRunner()).publish_devices(conn, cfg, now=1_700_000_100)
    runner = FakeRunner()
    BindSync(layout, runner).sign("lab.local")
    assert runner.calls == [["rndc", "sign", "lab.local", "IN", MAIN_VIEW]]


# --- repository limits -----------------------------------------------------------------------------

def test_duplicate_rules_and_too_many_devices_are_refused(conn):
    add(conn, KID, "youtube.com")
    with pytest.raises(ValidationError):
        add(conn, KID, "youtube.com")
    for n in range(policies.MAX_DEVICES - 1):
        add(conn, f"10.0.0.{n}/32", "youtube.com")
    add(conn, KID, "another.example")  # a known device can always get more rules
    with pytest.raises(ValidationError):
        add(conn, "10.0.1.1/32", "youtube.com")


# --- dashboard API ---------------------------------------------------------------------------------

def test_api_creates_lists_and_deletes_device_rules(admin):
    created = admin.post("/api/policies/device-rules", json={
        "client": "192.168.56.50", "domain": "YouTube.com", "category": "social", "note": "homework time"})
    assert created.status_code == 201
    rule = created.get_json()["data"]
    assert rule["client"] == KID and rule["domain"] == "youtube.com" and rule["created_by"] == "admin"
    listed = admin.get("/api/policies").get_json()["data"]["device_rules"]
    assert [r["id"] for r in listed] == [rule["id"]]
    assert admin.delete(f"/api/policies/device-rules/{rule['id']}").status_code == 200
    assert admin.delete(f"/api/policies/device-rules/{rule['id']}").status_code == 404


@pytest.mark.parametrize("payload", [
    {"client": "", "domain": "youtube.com"},
    {"client": "not-an-ip", "domain": "youtube.com"},
    {"client": "0.0.0.0/0", "domain": "youtube.com"},
    {"client": "192.168.56.50", "domain": "not a domain"},
    {"client": "192.168.56.50", "domain": "youtube.com", "category": "nope"},
])
def test_api_rejects_invalid_device_rules(admin, payload):
    assert admin.post("/api/policies/device-rules", json=payload).status_code == 422


def test_viewer_cannot_change_device_rules(viewer):
    assert viewer.post("/api/policies/device-rules",
                       json={"client": "192.168.56.50", "domain": "youtube.com"}).status_code == 403


def test_device_rule_changes_are_audited(admin, conn):
    admin.post("/api/policies/device-rules", json={"client": "192.168.56.50", "domain": "youtube.com"})
    row = conn.execute("SELECT action, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row["action"] == "device_rule.create" and row["detail"] == f"block youtube.com for {KID}"


# --- device allow rules, "whole Internet" and ready-made services ------------------------------------

def test_device_allow_beats_shared_blocks_for_that_device_only():
    policy = snapshot(device_rules={}, device_allow={KID: frozenset({"tiktok.com"})})
    assert not evaluate(policy, "www.tiktok.com", client="192.168.56.50").blocked
    assert evaluate(policy, "www.tiktok.com", client="192.168.56.51").blocked


def test_whole_internet_block_keeps_local_names_and_device_allows():
    policy = snapshot(device_rules={KID: {"*": "other"}}, device_allow={KID: frozenset({"school.edu"})})
    assert evaluate(policy, "github.com", client="192.168.56.50").blocked
    assert not evaluate(policy, "www.school.edu", client="192.168.56.50").blocked
    assert not evaluate(policy, "www.lab.local", client="192.168.56.50").blocked
    assert not evaluate(policy, "github.com", client="192.168.56.60").blocked


def test_device_zone_renders_allow_as_passthru_and_everything_as_apex_wildcard(conn):
    from dnscore.bind.render import render_rpz
    policies.create_device_rule(conn, client=KID, domain="*", category="other", note="", username="t", now=1)
    policies.create_device_rule(conn, client=KID, domain="school.edu", category="other", note="", username="t",
                                now=1, action="allow")
    entries = device_entries(conn, KID)
    assert entries.blocked == ("*",)
    assert set(entries.allowed) == {"school.edu", "lab.local", "56.168.192.in-addr.arpa"}  # local names stay
    text = render_rpz(entries, serial=1, forward_zone="lab.local")
    lines = [" ".join(line.split()) for line in text.splitlines()]
    assert "* CNAME ." in lines
    assert "school.edu CNAME rpz-passthru." in lines and "*.school.edu CNAME rpz-passthru." in lines


def test_api_device_allow_and_cutoff(admin):
    allowed = admin.post("/api/policies/device-rules",
                         json={"client": "192.168.56.50", "domain": "youtube.com", "action": "allow"})
    assert allowed.status_code == 201 and allowed.get_json()["data"]["action"] == "allow"
    cut = admin.post("/api/policies/device-rules", json={"client": "192.168.56.50", "everything": True})
    assert cut.status_code == 201 and cut.get_json()["data"]["domain"] == "*"
    bad = admin.post("/api/policies/device-rules",
                     json={"client": "192.168.56.50", "everything": True, "action": "allow"})
    assert bad.status_code == 422


def test_api_service_apply_and_remove(admin, conn):
    listed = admin.get("/api/policies").get_json()["data"]["services"]
    tiktok = next(s for s in listed if s["key"] == "tiktok")
    everyone = admin.post("/api/policies/services", json={"service": "tiktok"}).get_json()["data"]
    assert everyone["added"] == tiktok["domains"] and everyone["client"] is None
    again = admin.post("/api/policies/services", json={"service": "tiktok"}).get_json()["data"]
    assert again["added"] == [] and again["skipped"] == tiktok["domains"]
    device = admin.post("/api/policies/services",
                        json={"service": "tiktok", "action": "allow", "client": "192.168.56.50"}).get_json()["data"]
    assert device["client"] == KID and len(device["added"]) == len(tiktok["domains"])
    assert not evaluate(policies.load_snapshot(conn), "tiktok.com", client="192.168.56.50").blocked
    assert evaluate(policies.load_snapshot(conn), "tiktok.com", client="192.168.56.51").blocked
    removed = admin.post("/api/policies/services/remove", json={"service": "tiktok"}).get_json()["data"]
    assert removed["removed"] == len(tiktok["domains"])
    assert admin.post("/api/policies/services", json={"service": "nope"}).status_code == 422


def test_app_grouping_names_services_platforms_and_sites():
    from dnscore.apps import app_filter, app_for, estimate_minutes, site_of

    assert app_for("scontent.cdninstagram.com").key == "instagram"
    assert app_for("youtubei.googleapis.com").name == "YouTube"  # the most specific listed name wins
    assert app_for("maps.googleapis.com").name == "Google"
    assert app_for("www.daffodilvarsity.edu.bd").key == "site:daffodilvarsity.edu.bd"
    assert app_for("files.lab.local", ["lab.local"]).kind == "local"
    assert app_for("4.3.2.1.in-addr.arpa").kind == "reverse"
    assert site_of("localhost") == "localhost"
    assert estimate_minutes([]) == 0 and estimate_minutes([5]) == 1
    assert estimate_minutes([0, 5, 11]) == 7  # 0..5 one stretch (6 min); 11 is 6 minutes later (1 min)
    assert "googleapis.com" in app_filter("google") and app_filter("site:x.example") == ("x.example",)
    assert app_filter("nope") is None

"""Shared change services (dashboard API and dnsctl): database changes plus, in bind mode, BIND publishing."""
import random

import pytest

from dnscore import feeds
from dnscore.bind.ops import BindError
from dnscore.errors import NotFoundError, ValidationError
from dnscore.repositories import records, settings
from dnscore.services import changes

NOW = 1_800_000_000


class FakeBind:
    """Remembers what would be published; rejects candidate zone text containing `reject` like named-checkzone."""

    def __init__(self, reject: str | None = None, reload_error: str | None = None) -> None:
        self.events: list[tuple] = []
        self.reject = reject
        self.reload_error = reload_error

    def check_zone_text(self, zone, text):
        self.events.append(("check", zone, text))
        if self.reject and self.reject in text:
            raise BindError("check", f"BIND rejected the {zone} zone: {self.reject}")

    def publish_zone(self, conn, cfg, zone, **_options):
        self.events.append(("zone", zone))
        if self.reload_error:
            raise BindError("reload", self.reload_error)
        return True

    def publish_rpz(self, conn, cfg, *, now, force=False, **_options):
        self.events.append(("rpz", force))
        return 1

    def publish_config(self, conn, cfg, **_options):
        self.events.append(("config", tuple(settings.get(conn, "forwarders"))))
        if self.reject == "config":
            raise BindError("check", "BIND rejected the configuration: bad")
        return True

    def sign(self, zone):
        self.events.append(("sign", zone))


def context(conn, config, bind=None):
    return changes.ChangeContext(conn=conn, cfg=config, actor="tester", now=NOW, bind=bind)


def audit_actions(conn):
    return [row[0] for row in conn.execute("SELECT action FROM audit_log ORDER BY id")]


A_RECORD = {"type": "A", "name": "evilhost", "value": "192.168.56.66"}


def test_only_feed_changes_rebuild_the_large_feeds_zone(conn, config):
    """Measured on the live server: a block rule took 17 s, 10 s of it rebuilding the 340,000-name feeds zone
    it cannot change. Rules live in the rules zone; only feed categories need the feeds zone."""
    rebuilt = []

    class Recorder(FakeBind):
        def publish_rpz(self, conn, cfg, *, now, force=False, feeds=True, **_options):
            rebuilt.append(feeds)
            return 1

    ctx = context(conn, config, Recorder())
    rule = changes.create_rule(ctx, {"domain": "bad.example", "action": "block"})
    changes.delete_rule(ctx, rule["id"])
    changes.set_category(ctx, "other", False)
    changes.set_category(ctx, "social", False)
    assert rebuilt == [False, False, False, True]


def test_demo_mode_changes_only_the_database(conn, config):
    result = changes.create_record(context(conn, config), "lab.local", A_RECORD)
    assert result["record"]["name"] == "evilhost" and result["zone"]["name"] == "lab.local"
    assert audit_actions(conn)[-1] == "record.create"


def test_bind_mode_checks_the_candidate_zone_before_committing(conn, config):
    bind = FakeBind()
    changes.create_record(context(conn, config, bind), "lab.local", A_RECORD)
    kinds = [event[0] for event in bind.events]
    assert kinds == ["check", "zone"]
    assert "evilhost" in bind.events[0][2] and "192.168.56.66" in bind.events[0][2]


def test_record_rejected_by_bind_is_not_saved(conn, config):
    bind = FakeBind(reject="evilhost")
    with pytest.raises(BindError) as caught:
        changes.create_record(context(conn, config, bind), "lab.local", A_RECORD)
    assert caught.value.stage == "check"
    assert not records.lookup(conn, "lab.local", "evilhost", "A")
    assert "record.create" not in audit_actions(conn)
    assert [event[0] for event in bind.events] == ["check"]


def test_reload_failure_keeps_the_saved_record(conn, config):
    with pytest.raises(BindError) as caught:
        changes.create_record(context(conn, config, FakeBind(reload_error="rndc: connection refused")),
                              "lab.local", A_RECORD)
    assert caught.value.stage == "reload"
    assert records.lookup(conn, "lab.local", "evilhost", "A")
    assert audit_actions(conn)[-1] == "record.create"


def test_update_and_delete_preview_the_zone_with_the_change(conn, config):
    created = changes.create_record(context(conn, config), "lab.local", A_RECORD)["record"]
    bind = FakeBind()
    changes.update_record(context(conn, config, bind), created["id"], {**A_RECORD, "value": "192.168.56.67"})
    preview = bind.events[0][2]
    assert "192.168.56.67" in preview and "192.168.56.66" not in preview
    bind = FakeBind()
    changes.delete_record(context(conn, config, bind), created["id"])
    assert "evilhost" not in bind.events[0][2] and bind.events[1] == ("zone", "lab.local")
    with pytest.raises(NotFoundError):
        changes.delete_record(context(conn, config, bind), created["id"])


def test_conflicting_record_gets_the_friendly_message_before_bind_is_asked(conn, config):
    bind = FakeBind()
    with pytest.raises(ValidationError, match="CNAME"):
        changes.create_record(context(conn, config, bind), "lab.local", {"type": "A", "name": "portal",
                                                                        "value": "192.168.56.70"})
    assert bind.events == []


def test_policy_changes_republish_the_firewall_zone(conn, config):
    bind = FakeBind()
    ctx = context(conn, config, bind)
    rule = changes.create_rule(ctx, {"domain": "Bad.Example", "action": "block", "category": "malware"})
    assert rule["domain"] == "bad.example"
    changes.delete_rule(ctx, rule["id"])
    assert changes.set_category(ctx, "social", False)["enabled"] is False
    assert bind.events == [("rpz", False)] * 3
    with pytest.raises(ValidationError):
        changes.create_rule(ctx, {"domain": "x.example", "action": "maybe"})


def test_feed_sync_is_simulated_in_demo_and_downloads_the_real_lists_in_bind_mode(conn, config):
    demo = changes.sync_feeds(context(conn, config), random.Random(1))
    assert demo["synced"] > 0 and demo["categories"]
    bind = FakeBind()
    asked = []
    formats = {source.url: source.fmt for sources in feeds.SOURCES.values() for source in sources}

    def fetch(url):
        asked.append(url)
        name = f"threat-{len(asked)}.example"
        return f"0.0.0.0 {name}\n" if formats[url] == "hosts" else f"{name}\n"

    result = changes.sync_feeds(context(conn, config, bind), random.Random(1), fetch=fetch)
    assert sorted(asked) == sorted(source.url for sources in feeds.SOURCES.values() for source in sources)
    assert result["synced"] == len(feeds.SOURCES) and result["failed"] == []
    assert all(c["domain_count"] == 1 for c in result["categories"] if c["is_feed"])
    assert bind.events == [("rpz", True)]
    assert audit_actions(conn)[-1] == "feeds.sync"


SETTINGS = {"forwarders": ["9.9.9.9"], "acl": ["192.168.56.0/24"], "retention_days": 7, "rrl_rps": 20,
            "anonymize_clients": False}


def test_settings_are_published_and_rolled_back_when_bind_refuses_them(conn, config):
    bind = FakeBind()
    saved = changes.update_settings(context(conn, config, bind), SETTINGS)
    assert saved["forwarders"] == ["9.9.9.9"] and bind.events == [("config", ("9.9.9.9",))]
    rejecting = FakeBind(reject="config")
    with pytest.raises(BindError):
        changes.update_settings(context(conn, config, rejecting), {**SETTINGS, "forwarders": ["8.8.4.4"]})
    assert settings.get(conn, "forwarders") == ["9.9.9.9"]
    with pytest.raises(ValidationError):
        changes.update_settings(context(conn, config, bind), {**SETTINGS, "acl": []})


def test_signing_is_simulated_in_demo_and_delegated_to_rndc_in_bind_mode(conn, config):
    serial = records.require_zone(conn, "lab.local")["serial"]
    changes.sign_zone(context(conn, config))
    assert settings.get(conn, "dnssec")["signed_at"] == NOW
    assert records.require_zone(conn, "lab.local")["serial"] > serial
    bind = FakeBind()
    changes.sign_zone(context(conn, config, bind))
    assert bind.events == [("sign", "lab.local")]
    assert audit_actions(conn)[-2:] == ["dnssec.sign", "dnssec.sign"]

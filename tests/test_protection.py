"""The protection master switch: off = Sentinel still answers every lookup but blocks nothing."""
import dataclasses

import pytest
from click.testing import CliRunner

from cli import dnsctl
from dnscore.bind.ops import BindError
from dnscore.bind.render import render_options, render_zones
from dnscore.config import BindLayout
from dnscore.policy import PROTECTION_OFF, evaluate
from dnscore.repositories import policies, settings
from dnscore.services import changes

NOW = 1_800_000_000
SETTINGS = {"forwarders": ["9.9.9.9"], "acl": ["192.168.56.0/24"], "rrl_rps": 15}


class FakeBind:
    def __init__(self, fail: str | None = None) -> None:
        self.published: list[bool] = []
        self.fail = fail

    def publish_config(self, conn, cfg, **_options):
        self.published.append(settings.protection(conn)["enabled"])
        if self.fail:
            raise BindError(self.fail, f"BIND said no ({self.fail})")
        return True


def context(conn, config, bind=None, actor="tester"):
    return changes.ChangeContext(conn=conn, cfg=config, actor=actor, now=NOW, bind=bind)


def test_on_by_default(admin):
    assert admin.get("/api/protection").get_json()["data"] == {"enabled": True, "since": None, "by": None}
    assert admin.get("/api/status").get_json()["data"]["protection"]["enabled"] is True


def test_admin_turns_it_off_and_nothing_is_blocked(admin, conn):
    policies.create_rule(conn, domain="bad.example", action="block", category="malware", note="", username="t", now=1)
    assert evaluate(policies.load_snapshot(conn), "bad.example").blocked
    state = admin.put("/api/protection", json={"enabled": False}).get_json()["data"]
    assert state["enabled"] is False and state["by"] == "admin" and state["since"]
    decision = evaluate(policies.load_snapshot(conn), "x.bad.example")  # the cached snapshot noticed the switch
    assert not decision.blocked and decision.matched == PROTECTION_OFF
    assert evaluate(policies.load_snapshot(conn), "www.lab.local").matched == "local-zone"  # lab names as before
    tested = admin.post("/api/query", json={"domain": "bad.example", "type": "A"}).get_json()["data"]
    assert tested["policy"]["action"] == "allowed"
    audit = [row[0] for row in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'protection.%'")]
    assert audit == ["protection.off"]
    assert admin.put("/api/protection", json={"enabled": True}).get_json()["data"]["enabled"] is True
    assert evaluate(policies.load_snapshot(conn), "bad.example").blocked


def test_only_an_admin_switches_and_only_with_true_or_false(admin, viewer):
    assert viewer.put("/api/protection", json={"enabled": False}).status_code == 403
    assert viewer.get("/api/protection").status_code == 200
    assert admin.put("/api/protection", json={"enabled": "off"}).status_code == 422
    assert admin.put("/api/protection", json={}).status_code == 422


def test_switching_to_the_same_state_keeps_when_it_changed(conn, config):
    first = changes.set_protection(context(conn, config), {"enabled": False})
    later = changes.set_protection(changes.ChangeContext(conn=conn, cfg=config, actor="other", now=NOW + 60),
                                   {"enabled": False})
    assert later == first and first["since"] == NOW and first["by"] == "tester"


def test_bind_gets_the_change_and_a_refused_config_keeps_protection_on(conn, config):
    bind = FakeBind()
    changes.set_protection(context(conn, config, bind), {"enabled": False})
    assert bind.published == [False]
    changes.set_protection(context(conn, config, bind), {"enabled": True})
    refusing = FakeBind(fail="check")
    with pytest.raises(BindError):
        changes.set_protection(context(conn, config, refusing), {"enabled": False})
    assert settings.protection(conn)["enabled"] is True  # BIND refused it: the working configuration stays
    reload_failed = FakeBind(fail="reload")
    with pytest.raises(BindError):
        changes.set_protection(context(conn, config, reload_failed), {"enabled": False})
    assert settings.protection(conn)["enabled"] is False  # saved; named picks it up at the next reload


def test_bind_config_has_no_response_policy_while_off(config):
    on = render_options({**SETTINGS, "protection": {"enabled": True}}, BindLayout())
    assert 'response-policy { zone "rpz.local"; zone "rpz-feeds.local"; }' in on
    assert render_options(SETTINGS, BindLayout()) == on  # no stored value: on
    off = render_options({**SETTINGS, "protection": {"enabled": False, "since": NOW}}, BindLayout())
    assert "response-policy" not in off and "protection is switched off" in off
    devices = ["192.168.56.50/32"]
    assert render_zones(config, devices).count("response-policy") == 1  # the device view's own policy
    zones_off = render_zones(config, devices, protection=False)
    assert "response-policy" not in zones_off
    assert 'zone "rpz-feeds.local"' in zones_off  # the zones stay loaded: switching back on is quick


def test_dnsctl_shows_and_switches_protection(conn, config):
    def run(*args):
        session = dnsctl.Session(cfg=dataclasses.replace(config, mode="demo"), conn=conn, bind=None)
        return CliRunner().invoke(dnsctl.cli, list(args), obj=session)

    assert "Protection: ON" in run("protection").output
    off = run("protection", "off")
    assert off.exit_code == 0 and "Protection: OFF" in off.output and "nothing is blocked" in off.output
    assert "Protection: OFF" in run("status").output
    assert "Protection: ON" in run("protection", "on").output
    assert run("protection", "maybe").exit_code == 2

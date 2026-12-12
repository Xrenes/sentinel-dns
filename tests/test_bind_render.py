"""Text of the BIND files Sentinel generates: options, zones and the response-policy (firewall) zone."""
import dataclasses
from pathlib import Path

import pytest

from dnscore.bind.render import RpzEntries, feed_entries, render_options, render_rpz, render_zones, rpz_entries
from dnscore.config import BindLayout
from dnscore.repositories import policies

SETTINGS = {"forwarders": ["9.9.9.9", "1.1.1.1"], "acl": ["192.168.56.0/24", "10.10.0.0/16"], "rrl_rps": 15}


def test_options_limit_recursion_and_enable_the_firewall_and_logs():
    text = render_options(SETTINGS, BindLayout())
    trusted = text.split('acl "trusted" {')[1].split("};")[0]
    assert [line.strip() for line in trusted.strip().splitlines()] == [
        "127.0.0.1;", "::1;", "192.168.56.0/24;", "10.10.0.0/16;"]
    for fragment in ("allow-recursion { trusted; };", "allow-query-cache { trusted; };",
                     "allow-transfer { none; };", "forwarders { 9.9.9.9; 1.1.1.1; };", "dnssec-validation auto;",
                     "querylog yes;", "responses-per-second 15;",
                     'response-policy { zone "rpz.local"; zone "rpz-feeds.local"; }',  # rules first
                     'file "/var/log/named/queries.log"', "category rpz { sentinel_queries; };",
                     "inet 127.0.0.1 port 8053 allow { 127.0.0.1; };"):
        assert fragment in text
    assert "listen-on port" not in text  # port 53 is the default


def test_options_use_a_custom_port_and_paths():
    layout = BindLayout(port=5391, log_file=Path("/tmp/x/queries.log"), stats_url="http://127.0.0.1:18054/json/v1")
    text = render_options(SETTINGS, layout)
    assert "listen-on port 5391 { any; };" in text
    assert 'file "/tmp/x/queries.log"' in text
    assert "inet 127.0.0.1 port 18054" in text


def test_options_refuse_values_that_would_break_the_config():
    with pytest.raises(ValueError):
        render_options({**SETTINGS, "forwarders": ['1.1.1.1; }; include "/etc/shadow']}, BindLayout())


def test_zones_sign_the_forward_zone_with_separate_keys(config):
    text = render_zones(config)
    assert 'dnssec-policy "sentinel"' in text
    assert "ksk lifetime unlimited algorithm ecdsap256sha256;" in text
    assert "zsk lifetime P90D algorithm ecdsap256sha256;" in text
    forward = text.split('zone "lab.local" {')[1].split("};")[0]
    assert 'file "/var/lib/bind/sentinel/db.lab.local";' in forward
    assert "inline-signing yes;" in forward and 'key-directory "/var/lib/bind/keys";' in forward
    reverse = text.split('zone "56.168.192.in-addr.arpa" {')[1].split("};")[0]
    assert "dnssec-policy" not in reverse
    for zone in ("rpz.local", "rpz-feeds.local"):
        policy_zone = text.split(f'zone "{zone}" {{')[1].split('\nzone "')[0]
        assert "allow-query { localhost; };" in policy_zone
        assert f'file "/var/lib/bind/sentinel/db.{zone}";' in policy_zone


def test_policy_zone_holds_the_rules(conn):
    policies.create_rule(conn, domain="bitcoin-doubler.biz", action="block", category="crypto", note="", username="t",
                         now=1, replace=True)
    policies.create_rule(conn, domain="ads.example", action="block", category="advertising", note="", username="t",
                         now=1)
    policies.create_rule(conn, domain="good.ads.example", action="allow", category="other", note="", username="t",
                         now=1)
    policies.create_rule(conn, domain="example.org", action="allow", category="other", note="", username="t", now=1)
    policies.create_rule(conn, domain="www.example.org", action="block", category="other", note="", username="t",
                         now=1)
    entries = rpz_entries(conn)
    assert {"bitcoin-doubler.biz", "ads.example"} <= set(entries.blocked)
    assert "phishing-bank.net" not in entries.blocked  # feed lists live in the feeds zone
    assert "www.example.org" not in entries.blocked  # covered by the allow rule for example.org
    assert {"good.ads.example", "example.org"} <= set(entries.allowed)


def test_feeds_zone_holds_the_enabled_lists_without_redundant_names(conn):
    policies.seed_blocklist(conn, {"advertising": ["collapse.example", "ads.collapse.example"],
                                   "malware": ["printer.lab.local"]})
    policies.set_category_enabled(conn, "social", False)
    entries = feed_entries(conn)
    assert "phishing-bank.net" in entries.blocked and "collapse.example" in entries.blocked
    assert "ads.collapse.example" not in entries.blocked  # *.collapse.example already covers it
    assert "tiktok.com" not in entries.blocked  # social category switched off
    assert entries.allowed == ()
    assert not any(name.endswith("lab.local") for name in entries.blocked)


def test_fast_feeds_zone_matches_the_policy_definition(conn):
    """feed_entries walks parents itself (10 s -> about 1 s on the real 340,000 names); it must still equal
    the policy's own definition: enabled feed names, minus local names and names a listed parent covers."""
    from dnscore.catalog import FEED_CATEGORIES
    from dnscore.policy import candidate_names, is_local
    names = ["a.b.c.example", "b.c.example", "c.example", "deep.x.y.z.test", "z.test", "solo", "co.uk",
             "shop.co.uk", "printer.lab.local", "lab.local", "56.168.192.in-addr.arpa", "a.56.168.192.in-addr.arpa",
             "x.lab.local.example", "lab.localhost", "q.e.d.c.b.a.test", "c.b.a.test"]
    policies.seed_blocklist(conn, {"malware": names[:8], "advertising": names[8:]})
    policies.set_category_enabled(conn, "social", False)
    snapshot = policies.load_snapshot(conn)  # the original definition, over every listed name
    listed = {name for name, category in snapshot.blocklist.items()
              if category in FEED_CATEGORIES and category in snapshot.enabled
              and not is_local(name, snapshot.local_zones)}
    expected = {name for name in listed if listed.isdisjoint(candidate_names(name)[1:])}
    assert set(feed_entries(conn).blocked) == expected
    assert {"c.example", "z.test", "solo", "co.uk", "x.lab.local.example", "lab.localhost", "c.b.a.test"} <= expected
    assert "a.b.c.example" not in expected and "shop.co.uk" not in expected


def test_rpz_text_blocks_names_and_their_subdomains():
    entries = RpzEntries(blocked=("bad.example",), allowed=("ok.bad.example",))
    text = render_rpz(entries, serial=1_761_000_000, forward_zone="lab.local")
    lines = [line.split() for line in text.splitlines() if line and not line.startswith((";", "$"))]
    assert ["@", "IN", "SOA", "ns1.lab.local.", "hostmaster.lab.local.", "1761000000", "3600", "900", "1209600",
            "300"] in lines
    assert ["bad.example", "CNAME", "."] in lines and ["*.bad.example", "CNAME", "."] in lines
    assert ["ok.bad.example", "CNAME", "rpz-passthru."] in lines
    assert ["*.ok.bad.example", "CNAME", "rpz-passthru."] in lines


def test_rpz_text_skips_names_that_are_not_plain_hostnames():
    entries = RpzEntries(blocked=("bad.example", "evil.example\n@ IN NS x.", "a b.example"), allowed=())
    text = render_rpz(entries, serial=1, forward_zone="lab.local")
    assert "evil" not in text and "a b" not in text
    assert "bad.example" in text


def test_layout_paths_render_as_posix_even_on_windows(config):
    layout = BindLayout(zone_dir=Path("/srv/zones"), key_dir=Path("/srv/keys"))
    text = render_zones(dataclasses.replace(config, bind=layout))
    assert 'file "/srv/zones/db.lab.local";' in text and "\\" not in text

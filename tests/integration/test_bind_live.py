"""Live test against a throwaway named (BIND 9): Sentinel writes the files, named loads and answers them.

Linux only (skipped when named is not installed). Run as root inside the VM or WSL:
    python -m pytest -m bind tests/integration
"""
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import dns.exception
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import pytest

from dnscore import db
from dnscore.bind import dnssec, logs
from dnscore.bind.client import PROBE_SOURCE
from dnscore.bind.ops import BindError
from dnscore.bind.sync import BindSync
from dnscore.config import BindLayout, Config
from dnscore.repositories import policies, settings
from dnscore.services import bootstrap, changes, status
from dnscore.timeutil import now_ts

pytestmark = [pytest.mark.bind,
              pytest.mark.skipif(shutil.which("named") is None, reason="named (BIND 9) is not installed")]
DNS_PORT, RNDC_PORT, STATS_PORT = 5391, 9531, 18054
KEY_NAME = "sentinel-test"


def ask(name: str, rdtype: str, *, dnssec_ok: bool = False) -> dns.message.Message:
    query = dns.message.make_query(name, rdtype, want_dnssec=dnssec_ok)
    return dns.query.udp(query, "127.0.0.1", port=DNS_PORT, timeout=2)


def eventually(check, seconds: float = 15.0):
    deadline = time.monotonic() + seconds
    while True:
        try:
            result = check()
            if result:
                return result
        except (dns.exception.DNSException, OSError):
            pass
        if time.monotonic() > deadline:
            return check()
        time.sleep(0.25)


def answers(response: dns.message.Message, rdtype: str) -> list[str]:
    wanted = dns.rdatatype.from_text(rdtype)
    return [rdata.to_text() for rrset in response.answer if rrset.rdtype == wanted for rdata in rrset]


def _write_files(base: Path, layout: BindLayout) -> Path:
    key = subprocess.run(["tsig-keygen", "-a", "hmac-sha256", KEY_NAME], capture_output=True, text=True,
                         check=True).stdout
    options = f'options {{ default-key "{KEY_NAME}"; default-server 127.0.0.1; default-port {RNDC_PORT}; }};\n'
    (base / "rndc.conf").write_text(key + options, encoding="utf-8")
    controls = f'controls {{ inet 127.0.0.1 port {RNDC_PORT} allow {{ 127.0.0.1; }} keys {{ "{KEY_NAME}"; }}; }};\n'
    includes = f'include "{layout.conf_dir}/options.conf";\ninclude "{layout.conf_dir}/zones.conf";\n'
    top = base / "named.conf"
    top.write_text(key + controls + includes, encoding="utf-8")
    return top


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    base = tmp_path_factory.mktemp("bind")
    folders = {name: base / name for name in ("conf", "zones", "keys", "cache", "log")}
    for folder in folders.values():
        folder.mkdir()
    layout = BindLayout(conf_dir=folders["conf"], zone_dir=folders["zones"], key_dir=folders["keys"],
                        cache_dir=folders["cache"], log_file=folders["log"] / "queries.log", port=DNS_PORT,
                        stats_url=f"http://127.0.0.1:{STATS_PORT}/json/v1", rndc_conf=base / "rndc.conf")
    cfg = Config(mode="bind", db_path=base / "sentinel.db", secret_key="x" * 40, simulate=False, seed_history=False,
                 background_jobs=False, bind=layout)
    conn = db.connect(cfg.db_path)
    db.init_schema(conn)
    bootstrap.bootstrap(conn, cfg, now=now_ts())
    sync = BindSync(layout)
    sync.publish_all(conn, cfg, now=now_ts(), reload=False)
    top = _write_files(base, layout)
    subprocess.run(["named-checkconf", "-z", str(top)], check=True, capture_output=True, text=True)
    with (base / "named.out").open("w") as log:
        # -f: foreground but keep the configured logging (-g would send the query log to stderr)
        named = subprocess.Popen(["named", "-f", "-c", str(top)], stdout=log, stderr=subprocess.STDOUT)
    try:
        assert eventually(lambda: ask("lab.local", "SOA").rcode() == dns.rcode.NOERROR), "named did not start"
        yield SimpleNamespace(cfg=cfg, conn=conn, sync=sync, layout=layout, base=base)
    finally:
        named.terminate()
        named.wait(10)
        conn.close()


def context(live) -> changes.ChangeContext:
    return changes.ChangeContext(conn=live.conn, cfg=live.cfg, actor="cli:test", now=now_ts(), bind=live.sync)


def test_named_serves_the_generated_zones(live):
    assert answers(ask("www.lab.local", "A"), "A") == ["192.168.56.20"]
    assert answers(ask("lab.local", "MX"), "MX") == ["10 mail.lab.local."]
    assert answers(ask("20.56.168.192.in-addr.arpa", "PTR"), "PTR") == ["www.lab.local."]
    assert len(live.sync.check_all(live.cfg)) == 5  # configuration, two lab zones, two policy zones


def test_record_changes_reach_named(live):
    changes.create_record(context(live), "lab.local", {"type": "A", "name": "integration", "value": "192.168.56.77"})
    assert eventually(lambda: answers(ask("integration.lab.local", "A"), "A") == ["192.168.56.77"])


def test_a_zone_named_would_refuse_is_never_saved(live):
    with pytest.raises(BindError) as caught:  # in-zone NS target without an address: named-checkzone fails
        changes.create_record(context(live), "lab.local", {"type": "NS", "name": "@", "value": "ghost"})
    assert caught.value.stage == "check"
    assert answers(ask("lab.local", "NS"), "NS") == ["ns1.lab.local."]


def rpz_serial(zone: str = "rpz.local") -> int | None:
    soa = answers(ask(zone, "SOA"), "SOA")
    return int(soa[0].split()[2]) if soa else None


def log_lines(live) -> list[str]:
    return live.layout.log_file.read_text(encoding="utf-8").splitlines()


def logged(live, *parts: str) -> bool:
    return any(all(part in line for part in parts) for line in log_lines(live))


def test_sentinels_own_queries_come_from_the_probe_address_and_are_not_counted(live):
    assert status.probe_bind("lab.local", server="127.0.0.1", port=DNS_PORT)
    assert dnssec.read_state(live.layout, "lab.local")["enabled"] is not None  # the DNSSEC panel's queries
    assert eventually(lambda: logged(live, f"{PROBE_SOURCE}#", "lab.local")), "named did not log the probe"
    own_lines = [line for line in log_lines(live) if f" {PROBE_SOURCE}#" in line]
    result = logs.ingest_lines(live.conn, own_lines, snapshot=policies.load_snapshot(live.conn), anonymize=False)
    assert result.queries == 0 and result.blocked == 0 and result.own == len(own_lines) >= 2


def test_block_rules_reach_the_response_policy_zone(live):
    changes.create_rule(context(live), {"domain": "blocked-by-test.example", "action": "block", "category": "malware"})
    published = settings.get(live.conn, "rpz_serial")
    assert eventually(lambda: rpz_serial() == published), "named did not load the new response-policy zone"
    rewrite = "rpz QNAME NXDOMAIN rewrite www.blocked-by-test.example"

    def rewritten() -> bool:  # BIND rebuilds its policy database at most every min-update-interval (5 s)
        blocked = ask("www.blocked-by-test.example", "A").rcode() == dns.rcode.NXDOMAIN
        return blocked and rewrite in live.layout.log_file.read_text(encoding="utf-8")

    assert eventually(rewritten, 20)


def test_downloaded_feeds_are_enforced_and_allow_rules_still_win(live):
    policies.replace_category_list(live.conn, "malware", ["feed-blocked.example", "feed-allowed.example"],
                                   now=now_ts())
    live.sync.publish_rpz(live.conn, live.cfg, now=now_ts())  # what a feed sync does after downloading the lists
    changes.create_rule(context(live), {"domain": "feed-allowed.example", "action": "allow"})  # the rules zone only
    for zone, key in (("rpz-feeds.local", "rpz_feeds_serial"), ("rpz.local", "rpz_serial")):
        published = settings.get(live.conn, key)
        assert eventually(lambda: rpz_serial(zone) == published), f"named did not load {zone}"

    def blocked() -> bool:  # BIND rebuilds its policy database at most every min-update-interval (5 s)
        ask("www.feed-blocked.example", "A")
        return logged(live, "rpz QNAME NXDOMAIN rewrite www.feed-blocked.example", "rpz-feeds.local")

    def allowed() -> bool:  # same feeds zone, but the rules zone (consulted first) passes the name through
        before = sum("rewrite feed-allowed.example" in line for line in log_lines(live))
        ask("feed-allowed.example", "A")
        return sum("rewrite feed-allowed.example" in line for line in log_lines(live)) == before

    if not (eventually(blocked, 20) and eventually(allowed, 20)):
        pytest.fail("feed entries must be blocked and the rules zone's allow rule must win; BIND logged:\n"
                    + "\n".join([line for line in log_lines(live) if "feed-" in line][-12:]))


def test_forward_zone_is_signed_with_separate_keys(live):
    state = eventually(lambda: (lambda s: s if s["enabled"] else None)(dnssec.read_state(live.layout, "lab.local")))
    assert state and state["enabled"] is True and state["algorithm"] == "ECDSAP256SHA256"
    assert state["ksk_tag"] != state["zsk_tag"]
    assert state["ds_record"].startswith(f"lab.local. 3600 IN DS {state['ksk_tag']} 13 2 ")
    live.sync.sign("lab.local")


def test_settings_change_is_applied_with_reconfig(live):
    changes.update_settings(context(live), {"forwarders": ["9.9.9.9"], "acl": ["192.168.56.0/24"],
                                            "retention_days": 7, "rrl_rps": 30, "anonymize_clients": False})
    text = (live.layout.conf_dir / "options.conf").read_text(encoding="utf-8")
    assert "forwarders { 9.9.9.9; };" in text and "responses-per-second 30;" in text
    assert ask("lab.local", "SOA").rcode() == dns.rcode.NOERROR


def test_statistics_channel_answers(live):
    with urllib.request.urlopen(live.layout.stats_url + "/server", timeout=3) as response:
        assert response.status == 200


def ask_from(source: str, name: str, rdtype: str) -> dns.message.Message:
    return dns.query.udp(dns.message.make_query(name, rdtype), "127.0.0.1", port=DNS_PORT, timeout=2, source=source)


def test_device_rules_block_one_device_only(live):
    changes.update_settings(context(live), {"forwarders": ["9.9.9.9"], "acl": ["127.0.0.0/8"], "retention_days": 7,
                                            "rrl_rps": 30, "anonymize_clients": False})
    rule = changes.create_device_rule(context(live), {"client": "127.0.0.2", "domain": "device-test.example"})
    assert 'view "lab"' in (live.layout.conf_dir / "zones.conf").read_text(encoding="utf-8")
    rewrite = "127.0.0.2#"

    def blocked_for_device() -> bool:
        if ask_from("127.0.0.2", "www.device-test.example", "A").rcode() != dns.rcode.NXDOMAIN:
            return False
        return any(rewrite in line and "rpz QNAME NXDOMAIN rewrite www.device-test.example" in line
                   for line in log_lines(live))

    assert eventually(blocked_for_device, 20), "the device's own policy zone was not applied"
    ask_from("127.0.0.1", "www.device-test.example", "A")
    assert not any("127.0.0.1#" in line and "rewrite www.device-test.example" in line for line in log_lines(live))
    # the device still sees the lab zones (shared with in-view) and the shared rules
    assert answers(ask_from("127.0.0.2", "www.lab.local", "A"), "A") == ["192.168.56.20"]
    assert len(live.sync.check_all(live.cfg)) == 6  # plus the device zone

    changes.delete_device_rule(context(live), rule["id"])
    assert (live.layout.conf_dir / "zones.conf").read_text(encoding="utf-8").count("view ") == 1  # lab only
    assert eventually(lambda: answers(ask("www.lab.local", "A"), "A") == ["192.168.56.20"])

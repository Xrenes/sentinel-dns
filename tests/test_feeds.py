"""Real threat feeds (bind mode): download, parse and store each category's public blocklist."""
import dataclasses
import io
import urllib.error

import pytest

from dnscore import db, feeds
from dnscore.catalog import CATEGORY_BY_KEY, FEED_CATEGORIES
from dnscore.repositories import policies, settings
from dnscore.services import bootstrap

HOSTS = """\
# Title: test hosts
127.0.0.1 localhost
127.0.0.1 localhost.localdomain
::1 ip6-localhost
fe80::1%lo0 localhost
255.255.255.255 broadcasthost
0.0.0.0 0.0.0.0
0.0.0.0 Ads.Example.com
127.0.0.1 tracker.example.net   # inline comment
0.0.0.0 one.example.org two.example.org
0.0.0.0 not_a_domain-.com
0.0.0.0 printer.local
"""

DOMAINS = """\
# Format: domains
evil.example
www.evil.example.
192.0.2.7
singlelabel
*.wild.example
bücher.example
"""

SOURCES = {
    "malware": (feeds.FeedSource("Malware hosts", "https://feeds.test/malware", "hosts"),),
    "phishing": (feeds.FeedSource("Phish A", "https://feeds.test/phish-a", "domains"),
                 feeds.FeedSource("Phish B", "https://feeds.test/phish-b", "domains")),
}


def fetcher(pages):
    def fetch(url):
        page = pages[url]
        if isinstance(page, Exception):
            raise page
        return page
    return fetch


def blocklist(conn, category):
    return sorted(row[0] for row in conn.execute("SELECT domain FROM blocklist WHERE category = ?", (category,)))


def test_hosts_files_yield_only_real_domain_names():
    assert sorted(feeds.parse(HOSTS, "hosts")) == [
        "ads.example.com", "one.example.org", "tracker.example.net", "two.example.org"]


def test_domain_lists_are_normalised_and_cleaned():
    assert sorted(feeds.parse(DOMAINS, "domains")) == [
        "evil.example", "wild.example", "www.evil.example", "xn--bcher-kva.example"]


def test_every_feed_category_downloads_real_lists_over_https():
    assert set(feeds.SOURCES) == set(FEED_CATEGORIES)
    for category, sources in feeds.SOURCES.items():
        assert all(source.url.startswith("https://") for source in sources)
        assert CATEGORY_BY_KEY[category].feed == " + ".join(source.name for source in sources)


def test_sync_replaces_each_category_with_the_downloaded_names(conn):
    pages = {"https://feeds.test/malware": "0.0.0.0 dropper.example\n0.0.0.0 c2.example\n",
             "https://feeds.test/phish-a": "login-verify.example\n", "https://feeds.test/phish-b": "bank-alert.example\n"}
    results = feeds.sync(conn, now=5_000, fetch=fetcher(pages), sources=SOURCES)
    assert [(r.category, r.ok, r.count) for r in results] == [("malware", True, 2), ("phishing", True, 2)]
    assert blocklist(conn, "malware") == ["c2.example", "dropper.example"]  # the sample names are gone
    assert blocklist(conn, "phishing") == ["bank-alert.example", "login-verify.example"]
    malware = next(c for c in policies.list_categories(conn) if c["key"] == "malware")
    assert malware["domain_count"] == 2 and malware["last_synced_at"] == 5_000
    assert settings.get(conn, feeds.STATUS_KEY)["phishing"] == {"ok": True, "count": 2, "error": "", "at": 5_000}


def test_a_category_whose_downloads_all_fail_keeps_its_previous_list(conn):
    before = blocklist(conn, "phishing")
    pages = {"https://feeds.test/malware": "0.0.0.0 dropper.example\n",
             "https://feeds.test/phish-a": urllib.error.URLError("timed out"),
             "https://feeds.test/phish-b": "<html>Service unavailable</html>\n"}
    results = {r.category: r for r in feeds.sync(conn, now=5_000, fetch=fetcher(pages), sources=SOURCES)}
    assert results["phishing"].ok is False and results["phishing"].count == len(before)
    assert "Phish A" in results["phishing"].error and "no domain names" in results["phishing"].error
    assert blocklist(conn, "phishing") == before
    assert results["malware"].ok is True


def test_one_failing_source_does_not_drop_the_others(conn):
    gone = urllib.error.HTTPError("https://feeds.test/phish-b", 410, "Gone", {}, None)
    pages = {"https://feeds.test/malware": "0.0.0.0 dropper.example\n",
             "https://feeds.test/phish-a": "login-verify.example\n", "https://feeds.test/phish-b": gone}
    results = {r.category: r for r in feeds.sync(conn, now=5_000, fetch=fetcher(pages), sources=SOURCES)}
    assert results["phishing"].ok is True and "Phish B" in results["phishing"].error
    assert blocklist(conn, "phishing") == ["login-verify.example"]


def test_a_category_is_capped(conn):
    page = "".join(f"name{i}.example\n" for i in range(10))
    sources = {"phishing": (feeds.FeedSource("Big", "https://feeds.test/big", "domains"),)}
    results = feeds.sync(conn, now=1, fetch=fetcher({"https://feeds.test/big": page}), sources=sources, limit=4)
    assert results[0].count == 4 and len(blocklist(conn, "phishing")) == 4


def test_download_is_https_only_and_size_capped(monkeypatch):
    monkeypatch.setattr(feeds.urllib.request, "urlopen", lambda request, timeout: io.BytesIO(b"a.example\n" * 10))
    assert feeds.download("https://feeds.test/list", limit=1_000).startswith("a.example")
    with pytest.raises(feeds.FeedError):
        feeds.download("https://feeds.test/list", limit=20)
    with pytest.raises(feeds.FeedError):
        feeds.download("http://feeds.test/list")


def test_bind_mode_starts_without_sample_names_and_drops_them_from_older_installs(tmp_path, config):
    bind_cfg = dataclasses.replace(config, mode="bind", db_path=tmp_path / "bind.db")
    conn = db.connect(bind_cfg.db_path)
    db.init_schema(conn)
    bootstrap.bootstrap(conn, bind_cfg, now=1)
    assert conn.execute("SELECT COUNT(*) FROM blocklist").fetchone()[0] == 0  # empty until the feeds are downloaded
    # an older install started the firewall with the demo pool's sample names
    policies.seed_blocklist(conn, {"phishing": ["phishing-bank.net", "real-phish.example"], "ml": ["xk2j9q7vbn4zt.biz"]})
    conn.execute("UPDATE categories SET last_synced_at = 1")
    conn.commit()
    settings.put(conn, "blocklist_seeded", True)
    bootstrap.bootstrap(conn, bind_cfg, now=2)
    assert blocklist(conn, "phishing") == ["real-phish.example"] and blocklist(conn, "ml") == ["xk2j9q7vbn4zt.biz"]
    assert settings.get(conn, "blocklist_seeded") is None
    phishing = next(c for c in policies.list_categories(conn) if c["key"] == "phishing")
    assert phishing["domain_count"] == 1 and phishing["last_synced_at"] is None  # samples were never a real sync
    conn.close()


def test_policy_snapshot_is_reused_until_the_policy_changes(conn):
    first = policies.load_snapshot(conn)
    assert policies.load_snapshot(conn) is first
    policies.set_category_enabled(conn, "social", False)
    second = policies.load_snapshot(conn)
    assert second is not first and "social" not in second.enabled
    policies.replace_category_list(conn, "malware", ["new-c2.example"], now=1)
    assert policies.load_snapshot(conn).blocklist.get("new-c2.example") == "malware"
    policies.create_rule(conn, domain="allowed.example", action="allow", category="other", note="", username="t", now=1)
    assert "allowed.example" in policies.load_snapshot(conn).allow_rules
    settings.put(conn, "ml_threshold", 0.91)
    assert policies.load_snapshot(conn).ml_threshold == 0.91

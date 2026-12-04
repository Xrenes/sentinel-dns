"""Dashboard, analytics, status and threat-log endpoints over a known set of queries."""
import time

import pytest

from dnscore.repositories import querylog, stats


def event(ts, domain, action="allowed", *, category=None, source=None, severity=None,
          client="192.168.56.101", cached=1, ms=1.0, confidence=None):
    rcode = "NXDOMAIN" if action == "blocked" else "NOERROR"
    return (ts, client, domain, "A", action, rcode, cached, ms, category, source, severity, confidence)


@pytest.fixture
def traffic(conn):
    now = int(time.time())
    querylog.insert_rows(conn, [
        event(now - 50, "google.com"),
        event(now - 45, "google.com", cached=0, ms=31.0),
        event(now - 40, "doubleclick.net", "blocked", category="advertising", source="feed",
              severity="low", cached=0, ms=0.3),
        event(now - 30, "phishing-bank.net", "blocked", category="phishing", source="feed",
              severity="critical", cached=0, ms=0.4),
        event(now - 20, "phishing-bank.net", "blocked", category="phishing", source="feed",
              severity="critical", cached=0, ms=0.4, client="192.168.56.102"),
        event(now - 10, "bad-actor.top", "blocked", category="other", source="policy",
              severity="low", cached=0, ms=0.2),
    ])
    return now


def dashboard(admin):
    response = admin.get("/api/dashboard")
    assert response.status_code == 200
    return response.get_json()["data"]


def test_summary_counts(admin, traffic):
    summary = dashboard(admin)["summary"]
    assert summary["queries_today"] == 6
    assert summary["blocked_today"] == 4
    assert summary["critical_today"] == 2
    assert summary["allowed_today"] == 2
    assert summary["allow_rate"] == pytest.approx(33.3)
    assert summary["cache_hit_rate"] == 50.0


def test_recent_threats_are_grouped_by_domain(admin, traffic):
    threats = dashboard(admin)["threats"]
    assert [t["domain"] for t in threats] == ["phishing-bank.net", "bad-actor.top", "doubleclick.net"]
    phishing = threats[0]
    assert phishing["hits"] == 2
    assert phishing["severity"] == "critical"
    assert phishing["category"]["name"] == "Phishing"
    assert phishing["source_label"] == "Threat Intel"


def test_categories_have_percentages(admin, traffic):
    categories = dashboard(admin)["categories"]
    assert categories[0]["key"] == "phishing"
    assert categories[0]["blocks"] == 2
    assert categories[0]["pct"] == 50.0
    assert sum(c["blocks"] for c in categories) == 4


def test_status_and_traffic(admin, traffic):
    data = dashboard(admin)
    assert data["status"]["overall"] == "active"
    assert [card["key"] for card in data["status"]["cards"]] == ["engine", "feeds", "dnssec"]
    assert len(data["traffic"]["labels"]) == 24
    assert sum(data["traffic"]["blocked"]) == 4


@pytest.mark.parametrize("range_key, buckets", [("24h", 24), ("7d", 7)])
def test_analytics_shapes(admin, traffic, range_key, buckets):
    data = admin.get(f"/api/analytics?range={range_key}").get_json()["data"]
    assert len(data["traffic"]["labels"]) == buckets
    assert data["kpis"]["total"] == 6
    assert data["kpis"]["clients"] == 2
    assert {s["key"] for s in data["sources"]} == {"feed", "policy"}
    assert data["top_domains"][0]["domain"] == "google.com"
    assert data["top_blocked"][0]["domain"] == "phishing-bank.net"
    assert data["top_clients"][0]["client_ip"] == "192.168.56.101"
    assert data["top_clients"][0]["hostname"] == "lab-pc-01.lab.local"
    assert data["qtypes"][0] == {"type": "A", "count": 6}


def test_analytics_payload_is_cached_per_range(admin, monkeypatch):
    calls = []
    real = stats.range_kpis
    monkeypatch.setattr(stats, "range_kpis", lambda *args, **kwargs: calls.append(1) or real(*args, **kwargs))
    admin.get("/api/analytics?range=7d")
    admin.get("/api/analytics?range=7d")
    assert len(calls) == 1
    admin.get("/api/analytics?range=24h")
    assert len(calls) == 2


def test_analytics_rejects_unknown_range(admin):
    assert admin.get("/api/analytics?range=1y").status_code == 422


def test_threat_log_filters_and_paginates(admin, traffic):
    body = admin.get("/api/threats?range=24h&severity=critical&per_page=2&page=1").get_json()
    assert body["meta"]["total"] == 2
    assert body["meta"]["pages"] == 1
    assert len(body["data"]) == 2
    assert body["meta"]["severity_counts"]["critical"] == 2
    assert admin.get("/api/threats?q=PHISHING").get_json()["meta"]["total"] == 2


def test_threat_search_escapes_like_wildcards(admin, traffic):
    assert admin.get("/api/threats?q=%25").get_json()["meta"]["total"] == 0


def test_threat_log_validates_filters(admin):
    assert admin.get("/api/threats?severity=extreme").status_code == 422
    assert admin.get("/api/threats?page=0").status_code == 422


def test_status_endpoint(admin):
    status = admin.get("/api/status").get_json()["data"]
    assert status["mode"] == "demo"
    assert status["cards"][1]["state"] == "SYNCED"


def test_clients_lists_every_user_with_totals(admin, traffic):
    data = admin.get("/api/clients").get_json()["data"]
    assert data["summary"] == {"users": 2, "queries": 6, "blocked": 4, "threats": 2}
    first, second = data["clients"]
    assert (first["client_ip"], first["queries"], first["blocked"], first["threats"]) == ("192.168.56.101", 5, 3, 1)
    assert second["client_ip"] == "192.168.56.102"
    assert second["top_category"]["key"] == "phishing"


def test_client_detail_report(admin, traffic):
    data = admin.get("/api/clients/detail?ip=192.168.56.101").get_json()["data"]
    assert data["summary"]["queries"] == 5
    assert sum(data["traffic"]["allowed"]) == 2 and sum(data["traffic"]["blocked"]) == 3
    assert len(data["traffic"]["labels"]) == 24
    assert {c["category"]["key"] for c in data["categories"]} == {"advertising", "phishing", "other"}
    assert data["top_sites"] == [{"domain": "google.com", "count": 2}]
    assert data["threats"][0]["domain"] == "bad-actor.top"


def test_client_detail_rejects_bad_input(admin):
    assert admin.get("/api/clients/detail?ip=nope").status_code == 422
    assert admin.get("/api/clients?range=1y").status_code == 422


def test_viewer_can_see_users(viewer, traffic):
    assert viewer.get("/api/clients").status_code == 200


def test_admin_names_a_device_and_it_shows_everywhere(admin, traffic):
    saved = admin.put("/api/clients/name", json={"ip": "192.168.56.102", "name": "  Ali's   phone "})
    assert saved.get_json()["data"]["name"] == "Ali's phone"
    names = {c["client_ip"]: c["hostname"] for c in admin.get("/api/clients").get_json()["data"]["clients"]}
    assert names["192.168.56.102"] == "Ali's phone"
    threats = admin.get("/api/threats").get_json()["data"]
    assert {t["client_name"] for t in threats if t["client_ip"] == "192.168.56.102"} == {"Ali's phone"}
    top = admin.get("/api/analytics?range=24h").get_json()["data"]["top_clients"]
    assert {c["client_ip"]: c["hostname"] for c in top}["192.168.56.102"] == "Ali's phone"
    admin.put("/api/clients/name", json={"ip": "192.168.56.102", "name": ""})
    assert admin.get("/api/clients/detail?ip=192.168.56.102").get_json()["data"]["hostname"] == "lab-pc-02.lab.local"  # back to PTR


def test_device_name_rules(admin, viewer):
    assert admin.put("/api/clients/name", json={"ip": "nope", "name": "x"}).status_code == 422
    assert admin.put("/api/clients/name", json={"ip": "10.0.0.5", "name": "x" * 41}).status_code == 422
    assert viewer.put("/api/clients/name", json={"ip": "10.0.0.5", "name": "x"}).status_code == 403

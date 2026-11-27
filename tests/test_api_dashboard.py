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
        event(now - 10, "xk2j9q7vbn4zt.biz", "blocked", category="ml", source="ml",
              severity="critical", cached=0, ms=0.2, confidence=0.98),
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
    assert summary["critical_today"] == 3
    assert summary["allowed_today"] == 2
    assert summary["allow_rate"] == pytest.approx(33.3)
    assert summary["cache_hit_rate"] == 50.0


def test_recent_threats_are_grouped_by_domain(admin, traffic):
    threats = dashboard(admin)["threats"]
    assert [t["domain"] for t in threats] == ["xk2j9q7vbn4zt.biz", "phishing-bank.net", "doubleclick.net"]
    phishing = threats[1]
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
    assert [card["key"] for card in data["status"]["cards"]] == ["engine", "ml", "feeds", "dnssec"]
    assert len(data["traffic"]["labels"]) == 24
    assert sum(data["traffic"]["blocked"]) == 4


@pytest.mark.parametrize("range_key, buckets", [("24h", 24), ("7d", 7)])
def test_analytics_shapes(admin, traffic, range_key, buckets):
    data = admin.get(f"/api/analytics?range={range_key}").get_json()["data"]
    assert len(data["traffic"]["labels"]) == buckets
    assert data["kpis"]["total"] == 6
    assert data["kpis"]["clients"] == 2
    assert {s["key"] for s in data["sources"]} == {"feed", "policy", "ml"}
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
    assert body["meta"]["total"] == 3
    assert body["meta"]["pages"] == 2
    assert len(body["data"]) == 2
    assert body["meta"]["severity_counts"]["critical"] == 3
    assert admin.get("/api/threats?q=PHISHING").get_json()["meta"]["total"] == 2


def test_threat_search_escapes_like_wildcards(admin, traffic):
    assert admin.get("/api/threats?q=%25").get_json()["meta"]["total"] == 0


def test_threat_log_validates_filters(admin):
    assert admin.get("/api/threats?severity=extreme").status_code == 422
    assert admin.get("/api/threats?page=0").status_code == 422


def test_status_endpoint(admin):
    status = admin.get("/api/status").get_json()["data"]
    assert status["mode"] == "demo"
    assert status["cards"][2]["state"] == "SYNCED"

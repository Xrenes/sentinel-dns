"""Settings, DNSSEC, query tester and system information."""
import dns.exception
import dns.flags
import dns.message
import dns.rrset
import pytest


def fake_transport(query, server, timeout):
    response = dns.message.make_response(query)
    response.answer.append(dns.rrset.from_text(query.question[0].name, 300, "IN", "A", "93.184.216.34"))
    response.flags |= dns.flags.AD
    return response


def query(admin, domain, rtype="A"):
    response = admin.post("/api/query", json={"domain": domain, "type": rtype})
    assert response.status_code == 200, response.get_json()
    return response.get_json()["data"]


def test_settings_roundtrip(admin):
    assert admin.get("/api/settings").get_json()["data"]["forwarders"] == ["1.1.1.1", "8.8.8.8"]
    payload = {"forwarders": ["9.9.9.9"], "acl": ["192.168.56.7/24", "10.0.0.0/8"],
               "retention_days": 14, "rrl_rps": 50, "anonymize_clients": True}
    saved = admin.put("/api/settings", json=payload)
    assert saved.status_code == 200
    assert saved.get_json()["data"]["acl"] == ["192.168.56.0/24", "10.0.0.0/8"]


@pytest.mark.parametrize("patch", [
    {"forwarders": []}, {"forwarders": ["nope"]}, {"acl": ["300.0.0.0/8"]},
    {"retention_days": 0}, {"rrl_rps": 5000}, {"anonymize_clients": "yes"},
])
def test_settings_validation(admin, patch):
    current = admin.get("/api/settings").get_json()["data"]
    assert admin.put("/api/settings", json={**current, **patch}).status_code == 422


def test_dnssec_resign(admin):
    before = admin.get("/api/dnssec").get_json()["data"]
    after = admin.post("/api/dnssec/sign").get_json()["data"]
    assert after["expires_at"] > before["expires_at"]
    assert after["ds_record"].startswith("lab.local. 3600 IN DS")


def test_query_local_zone(admin):
    data = query(admin, "www.lab.local")
    assert data["status"] == "resolved"
    assert data["authoritative"] is True
    assert data["answers"][0]["value"] == "192.168.56.20"


def test_query_follows_cname_inside_zone(admin):
    assert [a["type"] for a in query(admin, "portal.lab.local")["answers"]] == ["CNAME", "A"]


def test_query_nxdomain_in_local_zone(admin):
    data = query(admin, "missing.lab.local")
    assert (data["status"], data["rcode"]) == ("nxdomain", "NXDOMAIN")


def test_query_reverse_lookup_from_ip(admin):
    data = query(admin, "192.168.56.20", "PTR")
    assert data["domain"] == "20.56.168.192.in-addr.arpa"
    assert data["answers"][0]["value"] == "www.lab.local."


def test_query_blocked_domain_is_logged(admin, conn):
    data = query(admin, "phishing-bank.net")
    assert data["status"] == "blocked"
    assert data["policy"]["severity"] == "critical"
    row = conn.execute("SELECT action, category FROM query_log ORDER BY id DESC LIMIT 1").fetchone()
    assert (row["action"], row["category"]) == ("blocked", "phishing")


def test_query_upstream(admin, app):
    app.config["DNS_TRANSPORT"] = fake_transport
    data = query(admin, "example.com")
    assert data["status"] == "resolved"
    assert data["dnssec"]["ad"] is True
    assert data["server"] == "1.1.1.1"


def test_query_upstream_timeout(admin, app):
    def timeout(query, server, seconds):
        raise dns.exception.Timeout()

    app.config["DNS_TRANSPORT"] = timeout
    assert query(admin, "example.com")["status"] == "timeout"


def test_query_validation(admin):
    assert admin.post("/api/query", json={"domain": "bad domain"}).status_code == 422
    assert admin.post("/api/query", json={"domain": "example.com", "type": "HINFO"}).status_code == 422
    assert admin.post("/api/query", json={"domain": "fe80::1%eth0", "type": "PTR"}).status_code == 422
    assert admin.post("/api/query", json={"domain": "evil.com\n.", "type": "A"}).status_code == 422


def test_system_info(admin):
    data = admin.get("/api/system").get_json()["data"]
    assert data["mode"] == "demo"
    assert data["version"]


def test_viewer_cannot_change_settings(viewer):
    current = viewer.get("/api/settings").get_json()["data"]
    assert viewer.put("/api/settings", json=current).status_code == 403
    assert viewer.post("/api/dnssec/sign").status_code == 403


def test_lookup_shows_real_ip_of_a_blocked_name(admin, app):
    app.config["DNS_TRANSPORT"] = fake_transport
    data = admin.get("/api/lookup?domain=phishing-bank.net").get_json()["data"]
    assert {"type": "A", "value": "93.184.216.34", "ttl": 300} in data["addresses"]
    assert data["policy"]["action"] == "blocked"
    assert data["server"] == "1.1.1.1"


def test_lookup_local_name_uses_the_zone(admin):
    data = admin.get("/api/lookup?domain=lab.local").get_json()["data"]
    assert data["server"] == "Local zone"
    assert data["policy"]["action"] == "allowed"


def test_lookup_rejects_bad_name(admin):
    assert admin.get("/api/lookup?domain=not a name").status_code == 422


def test_lookup_needs_login(client):
    assert client.get("/api/lookup?domain=example.com").status_code == 401

"""Blocklist categories, custom rules, ML settings and feed sync."""
import dns.flags
import dns.message
import dns.rrset


def fake_transport(query, server, timeout):
    response = dns.message.make_response(query)
    response.answer.append(dns.rrset.from_text(query.question[0].name, 300, "IN", "A", "93.184.216.34"))
    response.flags |= dns.flags.AD
    return response


def resolve(admin, domain):
    return admin.post("/api/query", json={"domain": domain, "type": "A"}).get_json()["data"]


def test_policies_overview(admin):
    data = admin.get("/api/policies").get_json()["data"]
    assert [c["key"] for c in data["categories"]][:3] == ["advertising", "tracking", "social"]
    assert any(r["domain"] == "googletagmanager.com" and r["action"] == "allow" for r in data["rules"])
    assert data["ml"] == {"threshold": 0.85, "auto_block": True, "model": "heuristic-v0"}


def test_disabling_a_category_stops_blocking(admin, app):
    app.config["DNS_TRANSPORT"] = fake_transport
    assert resolve(admin, "tiktok.com")["status"] == "blocked"
    response = admin.patch("/api/policies/categories/social", json={"enabled": False})
    assert response.status_code == 200
    assert response.get_json()["data"]["enabled"] is False
    assert resolve(admin, "tiktok.com")["status"] == "resolved"


def test_category_errors(admin):
    assert admin.patch("/api/policies/categories/nope", json={"enabled": False}).status_code == 404
    assert admin.patch("/api/policies/categories/social", json={"enabled": "yes"}).status_code == 422


def test_custom_block_rule_blocks_subdomains(admin):
    created = admin.post("/api/policies/rules", json={
        "domain": "Bad-Site.Example.com", "action": "block", "category": "malware", "note": "test",
    })
    assert created.status_code == 201
    rule = created.get_json()["data"]
    assert rule["domain"] == "bad-site.example.com"
    assert rule["created_by"] == "admin"
    result = resolve(admin, "www.bad-site.example.com")
    assert result["status"] == "blocked"
    assert result["policy"]["source"] == "policy"
    assert result["policy"]["category"]["key"] == "malware"


def test_allow_rule_overrides_feed(admin, app):
    app.config["DNS_TRANSPORT"] = fake_transport
    assert admin.post("/api/policies/rules", json={"domain": "doubleclick.net", "action": "allow"}).status_code == 201
    assert resolve(admin, "ad.doubleclick.net")["status"] == "resolved"


def test_rule_validation(admin):
    payload = {"domain": "dup.example.com", "action": "block"}
    assert admin.post("/api/policies/rules", json=payload).status_code == 201
    assert admin.post("/api/policies/rules", json=payload).status_code == 422
    assert admin.post("/api/policies/rules", json={"domain": "not a domain", "action": "block"}).status_code == 422
    assert admin.post("/api/policies/rules", json={"domain": "ok.example.com", "action": "maybe"}).status_code == 422
    assert admin.post("/api/policies/rules", json={"domain": "ok.example.com", "action": "block",
                                                    "category": "nope"}).status_code == 422


def test_delete_rule(admin):
    rule = admin.post("/api/policies/rules", json={"domain": "gone.example.com", "action": "allow"}).get_json()["data"]
    assert admin.delete(f"/api/policies/rules/{rule['id']}").status_code == 200
    assert admin.delete(f"/api/policies/rules/{rule['id']}").status_code == 404


def test_ml_settings(admin):
    saved = admin.put("/api/policies/ml", json={"threshold": 0.9, "auto_block": False})
    assert saved.status_code == 200
    assert saved.get_json()["data"] == {"threshold": 0.9, "auto_block": False, "model": "heuristic-v0"}
    assert admin.put("/api/policies/ml", json={"threshold": 1.5, "auto_block": True}).status_code == 422
    assert admin.put("/api/policies/ml", json={"threshold": 0.9, "auto_block": "no"}).status_code == 422


def test_sync_feeds_updates_timestamps(admin):
    before = {c["key"]: c["last_synced_at"] for c in admin.get("/api/policies").get_json()["data"]["categories"]}
    response = admin.post("/api/policies/sync")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["synced"] == 8
    after = {c["key"]: c["last_synced_at"] for c in data["categories"]}
    assert after["malware"] > before["malware"]


def test_viewer_cannot_change_policies(viewer):
    assert viewer.get("/api/policies").status_code == 200
    assert viewer.post("/api/policies/rules", json={"domain": "x.example.com", "action": "block"}).status_code == 403

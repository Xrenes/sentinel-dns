"""Zone and record management through the REST API."""
FORWARD = "/api/zones/lab.local/records"


def zone_serial(admin, name="lab.local"):
    zones = admin.get("/api/zones").get_json()["data"]
    return next(z for z in zones if z["name"] == name)["serial"]


def test_lists_default_zones(admin):
    zones = {z["name"]: z for z in admin.get("/api/zones").get_json()["data"]}
    assert zones["lab.local"]["kind"] == "forward"
    assert zones["lab.local"]["record_count"] >= 10
    assert zones["lab.local"]["dnssec_enabled"] is True
    assert zones["56.168.192.in-addr.arpa"]["kind"] == "reverse"


def test_lists_records(admin):
    records = admin.get(FORWARD).get_json()["data"]
    assert any(r["name"] == "www" and r["type"] == "A" for r in records)


def test_unknown_zone_is_404(admin):
    assert admin.get("/api/zones/nope.local/records").status_code == 404


def test_create_record_bumps_serial(admin):
    before = zone_serial(admin)
    response = admin.post(FORWARD, json={"type": "A", "name": "test", "value": "192.168.56.77", "ttl": 300})
    assert response.status_code == 201
    data = response.get_json()["data"]
    assert data["record"]["name"] == "test"
    assert data["zone"]["serial"] > before


def test_validation_errors_name_the_field(admin):
    response = admin.post(FORWARD, json={"type": "A", "name": "bad name", "value": "192.168.56.1"})
    assert response.status_code == 422
    body = response.get_json()
    assert body["details"] == {"name": body["error"]}


def test_duplicate_and_cname_conflicts(admin):
    assert admin.post(FORWARD, json={"type": "A", "name": "www", "value": "192.168.56.20"}).status_code == 422
    assert admin.post(FORWARD, json={"type": "CNAME", "name": "www", "value": "files"}).status_code == 422
    assert admin.post(FORWARD, json={"type": "A", "name": "portal", "value": "192.168.56.99"}).status_code == 422


def test_update_and_delete_record(admin):
    created = admin.post(FORWARD, json={"type": "TXT", "name": "note", "value": "hello"}).get_json()["data"]["record"]
    updated = admin.put(f"/api/records/{created['id']}",
                        json={"type": "TXT", "name": "note", "value": "hello world", "ttl": 600})
    assert updated.status_code == 200
    assert updated.get_json()["data"]["record"]["value"] == "hello world"
    assert admin.delete(f"/api/records/{created['id']}").status_code == 200
    assert admin.delete(f"/api/records/{created['id']}").status_code == 404


def test_zone_file_contains_records(admin):
    text = admin.get("/api/zones/lab.local/zonefile").get_json()["data"]["text"]
    assert "$ORIGIN lab.local." in text
    assert "192.168.56.20" in text


def test_reverse_zone_accepts_ptr(admin):
    response = admin.post("/api/zones/56.168.192.in-addr.arpa/records",
                          json={"type": "PTR", "name": "77", "value": "test.lab.local"})
    assert response.status_code == 201


def test_reverse_zone_requires_fully_qualified_targets(admin):
    response = admin.post("/api/zones/56.168.192.in-addr.arpa/records",
                          json={"type": "PTR", "name": "78", "value": "printer"})
    assert response.status_code == 422
    body = response.get_json()
    assert body["details"] == {"value": body["error"]}


def test_viewer_is_read_only(viewer):
    assert viewer.get("/api/zones").status_code == 200
    response = viewer.post(FORWARD, json={"type": "A", "name": "x", "value": "192.168.56.5"})
    assert response.status_code == 403

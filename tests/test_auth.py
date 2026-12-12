"""Authentication, CSRF protection, brute-force lockout and security headers."""
import dataclasses
from concurrent.futures import ThreadPoolExecutor

from conftest import ADMIN_PASSWORD, login

from dnscore.passwords import HashingBusy
from web import auth
from web.security import RateLimiter


def test_login_page_renders_with_csrf_field(client):
    response = client.get("/login")
    assert response.status_code == 200
    assert b'name="csrf_token"' in response.data


def test_pages_redirect_to_login_when_anonymous(client):
    response = client.get("/policies")
    assert response.status_code == 302
    assert "/login?next=/policies" in response.headers["Location"]


def test_api_requires_authentication(client):
    response = client.get("/api/dashboard")
    assert response.status_code == 401
    assert response.get_json()["success"] is False


def test_wrong_password_is_rejected(client):
    response = login(client, "admin", "wrong-password")
    assert response.status_code == 401
    assert b"Invalid username or password" in response.data


def test_successful_login_opens_dashboard(client):
    response = login(client, "admin", ADMIN_PASSWORD)
    assert response.status_code == 302
    assert response.headers["Location"] == "/"
    assert client.get("/").status_code == 200


def test_login_ignores_external_next_urls(client):
    client.get("/login")
    with client.session_transaction() as sess:
        token = sess["_csrf"]
    response = client.post(
        "/login?next=//evil.example/steal",
        data={"username": "admin", "password": ADMIN_PASSWORD, "csrf_token": token},
    )
    assert response.headers["Location"] == "/"


def test_login_without_csrf_token_fails(client):
    client.get("/login")
    response = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert response.status_code == 400


def test_api_write_without_csrf_header_fails(admin):
    response = admin.raw.post("/api/policies/rules", json={"domain": "x.example.com", "action": "block"})
    assert response.status_code == 400
    assert "CSRF" in response.get_json()["error"]


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        login(client, "admin", "nope-nope-nope")
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 429


def test_logout_clears_session(admin):
    assert admin.post("/logout").status_code == 302
    assert admin.get("/api/dashboard").status_code == 401


def test_security_headers(client):
    response = client.get("/login")
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "style-src 'self';" in csp and "style-src-attr 'unsafe-inline'" in csp
    assert "style-src 'self' 'unsafe-inline'" not in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Strict-Transport-Security" not in response.headers


def test_hsts_is_sent_only_with_secure_cookies(app, client):
    app.config["SESSION_COOKIE_SECURE"] = True
    assert client.get("/login").headers["Strict-Transport-Security"].startswith("max-age=")


def test_static_files_stay_cacheable(client):
    assert client.get("/static/css/base.css").headers.get("Cache-Control") != "no-store"


def test_non_ascii_csrf_tokens_are_rejected_cleanly(client, admin):
    client.get("/login")
    form = client.post("/login", data={"username": "admin", "password": "x", "csrf_token": "tök€n"})
    assert form.status_code == 400
    header = admin.raw.post("/api/policies/rules", json={"domain": "x.example.com", "action": "block"},
                            headers={"X-CSRF-Token": "töken"})
    assert header.status_code == 400


def test_ip_limit_stops_username_spraying(app, client):
    state = app.extensions["sentinel"]
    small = dataclasses.replace(state.limiters, login_ip=RateLimiter(3, 300))
    app.extensions["sentinel"] = dataclasses.replace(state, limiters=small)
    for name in ("alice", "bob", "carol"):
        assert login(client, name, "wrong-password-1").status_code == 401
    assert login(client, "dave", "wrong-password-1").status_code == 429


def test_parallel_wrong_passwords_never_exceed_the_limit(app, monkeypatch):
    calls = []
    real_verify = auth.verify_password

    def counting_verify(password_hash, password):
        calls.append(password)
        return real_verify(password_hash, password)

    monkeypatch.setattr(auth, "verify_password", counting_verify)

    def attempt(_):
        return login(app.test_client(), "admin", "wrong-password-x").status_code

    with ThreadPoolExecutor(max_workers=12) as pool:
        statuses = list(pool.map(attempt, range(12)))
    assert len(calls) <= 5
    assert statuses.count(429) >= 7


def test_lockout_and_logout_are_audited(client, admin, conn):
    for _ in range(5):
        login(client, "admin", "nope-nope-nope")
    admin.post("/logout")
    actions = {row[0] for row in conn.execute("SELECT action FROM audit_log")}
    assert {"auth.lockout", "auth.logout"} <= actions


def test_logins_are_recorded(admin):
    logins = admin.get("/api/activity").get_json()["data"]["logins"]
    assert logins[0]["username"] == "admin"
    assert logins[0]["success"] is True


def test_unknown_api_route_returns_json_404(admin):
    response = admin.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.get_json()["success"] is False


def test_request_paths_cannot_forge_log_lines(client, viewer, caplog):
    client.post("/api/x%0aWARNING%20sentinel:%20FORGED")
    viewer.post("/api/zones/lab%0aFORGED/records", json={"type": "A", "name": "x", "value": "192.168.56.9"})
    messages = [record.getMessage() for record in caplog.records]
    assert any("CSRF" in m for m in messages) and any("Forbidden" in m for m in messages)
    assert not any("\n" in m for m in messages)


def test_logging_in_again_ends_the_previous_session(app):
    client = app.test_client()
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    stale = client.get_cookie("sentinel_session").value
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    replay = app.test_client()
    replay.set_cookie("sentinel_session", stale)
    assert replay.get("/api/users").status_code == 401
    assert client.get("/api/users").status_code == 200


def test_busy_hashing_does_not_use_up_login_attempts(app, monkeypatch):
    def busy(*_args):
        raise HashingBusy("The server is busy - try again in a moment")

    monkeypatch.setattr(auth, "verify_password", busy)
    client = app.test_client()
    for _ in range(6):
        assert login(client, "admin", ADMIN_PASSWORD).status_code == 503
    monkeypatch.undo()
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302


def test_merged_pages_redirect_to_dashboard(admin):
    for old, new in (("/analytics", "/"), ("/users", "/devices")):
        response = admin.get(old)
        assert response.status_code == 302 and response.headers["Location"].endswith(new)


def test_device_pages(admin, viewer):
    assert admin.get("/devices").status_code == 200
    page = admin.get("/devices/192.168.56.101")
    assert page.status_code == 200 and b'"device": "192.168.56.101"' in page.data
    assert b'aria-current="page"' in page.data and b"DEVICES" in page.data  # the Devices menu entry stays lit
    assert admin.get("/devices/not-an-ip").status_code == 404
    assert viewer.get("/devices/192.168.56.101").status_code == 200


def test_protection_switch_in_every_page(admin, viewer):
    page = admin.get("/policies").data
    assert b'id="protection-switch"' in page and b'aria-checked="true"' in page and b"PROTECTION ON" in page
    assert b'id="protection-banner" role="alert" hidden' in page
    viewer_page = viewer.get("/policies").data
    assert b'id="protection-switch"' in viewer_page and b"Only an administrator" in viewer_page
    admin.put("/api/protection", json={"enabled": False})
    page = admin.get("/domains").data
    assert b"PROTECTION OFF" in page and b'aria-checked="false"' in page
    assert b'id="protection-banner" role="alert" hidden' not in page

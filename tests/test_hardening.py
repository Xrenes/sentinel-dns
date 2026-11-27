"""Bind-mode honesty, query-tester limits, ML switch, rule replacement, secrets, the run guard,
waitress limits, reverse-proxy client addresses and malformed input."""
import dataclasses
import os
from pathlib import Path

import dns.flags
import dns.message
import dns.rrset
import pytest
from conftest import ADMIN_PASSWORD, ApiClient, login
from waitress.adjustments import Adjustments
from waitress.proxy_headers import proxy_headers_middleware

import run
from dnscore import config as config_module
from dnscore.bind import dnssec
from dnscore.bind.ops import BindError
from dnscore.config import Config, load_config, write_private_file
from dnscore.passwords import INITIAL_PASSWORD_FILE
from dnscore.repositories import policies, settings, users
from dnscore.services.bootstrap import bootstrap
from dnscore.timeutil import now_ts
from web import create_app
from web.security import RateLimiter
from web.state import get_db

DGA = "xk2j9q7vbn4zt.biz"


def fake_transport(query, server, timeout):
    response = dns.message.make_response(query)
    response.answer.append(dns.rrset.from_text(query.question[0].name, 300, "IN", "A", "93.184.216.34"))
    response.flags |= dns.flags.AD
    return response


class RecordingBind:
    """Fake BIND publisher for bind-mode API tests (dnscore.bind.sync.BindSync has its own tests)."""

    def __init__(self, fail: str | None = None) -> None:
        self.events: list[str] = []
        self.fail = fail

    def _event(self, name: str, stage: str) -> None:
        self.events.append(name)
        if self.fail == stage:
            raise BindError(stage, f"BIND said no ({stage})")

    def check_zone_text(self, zone, text):
        self._event(f"check {zone}", "check")

    def publish_zone(self, conn, cfg, zone, **_options):
        self._event(f"zone {zone}", "reload")
        return True

    def publish_rpz(self, conn, cfg, *, now, force=False, **_options):
        self._event("rpz", "reload")
        return 1

    def publish_config(self, conn, cfg, **_options):
        self._event("config", "reload")
        return True

    def sign(self, zone):
        self._event(f"sign {zone}", "reload")


def use_bind(app, publisher: RecordingBind) -> RecordingBind:
    app.extensions["sentinel"] = dataclasses.replace(app.extensions["sentinel"], bind=publisher)
    return publisher


@pytest.fixture
def bind_app(tmp_path):
    cfg = Config(mode="bind", db_path=tmp_path / "bind.db", secret_key="b" * 40, simulate=False,
                 seed_history=False, background_jobs=False, admin_password=ADMIN_PASSWORD)
    app = create_app(cfg)
    use_bind(app, RecordingBind())
    return app


@pytest.fixture
def bind_admin(bind_app):
    client = bind_app.test_client()
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    return ApiClient(client)


def test_bind_mode_applies_every_change_through_bind(bind_app, bind_admin):
    record = {"type": "A", "name": "x", "value": "192.168.56.9"}
    created = bind_admin.post("/api/zones/lab.local/records", json=record)
    assert created.status_code == 201
    record_id = created.get_json()["data"]["record"]["id"]
    steps = [
        ("put", f"/api/records/{record_id}", {**record, "value": "192.168.56.8"}),
        ("delete", f"/api/records/{record_id}", None),
        ("patch", "/api/policies/categories/social", {"enabled": False}),
        ("put", "/api/policies/ml", {"threshold": 0.9, "auto_block": True}),
        ("put", "/api/settings", {"forwarders": ["9.9.9.9"], "acl": ["10.0.0.0/8"], "retention_days": 7,
                                  "rrl_rps": 20, "anonymize_clients": False}),
        ("post", "/api/policies/sync", None),
        ("post", "/api/dnssec/sign", None),
    ]
    for method, url, body in steps:
        response = getattr(bind_admin, method)(url, json=body) if body is not None else getattr(bind_admin, method)(url)
        assert response.status_code == 200, (url, response.get_json())
    rule = bind_admin.post("/api/policies/rules", json={"domain": "x.example.com", "action": "block"})
    assert rule.status_code == 201
    assert bind_admin.delete(f"/api/policies/rules/{rule.get_json()['data']['id']}").status_code == 200
    assert bind_app.extensions["sentinel"].bind.events == [
        "check lab.local", "zone lab.local", "check lab.local", "zone lab.local", "check lab.local",
        "zone lab.local", "rpz", "rpz", "config", "rpz", "sign lab.local", "rpz", "rpz",
    ]


@pytest.mark.parametrize("fail, status", [("check", 422), ("reload", 502)])
def test_bind_errors_reach_the_user(bind_app, bind_admin, fail, status):
    use_bind(bind_app, RecordingBind(fail))
    response = bind_admin.post("/api/zones/lab.local/records", json={"type": "A", "name": "y", "value": "192.168.56.7"})
    assert response.status_code == status
    assert "BIND said no" in response.get_json()["error"]
    names = {row["name"] for row in bind_admin.get("/api/zones/lab.local/records").get_json()["data"]}
    assert ("y" in names) is (fail == "reload")  # a rejected change is not saved; a failed reload is


def test_bind_mode_reads_and_account_changes_still_work(bind_admin):
    assert bind_admin.get("/api/zones").status_code == 200
    assert bind_admin.get("/api/users").status_code == 200
    changed = bind_admin.post("/api/account/password",
                              json={"current_password": ADMIN_PASSWORD, "new_password": "another-secret-1"})
    assert changed.status_code == 200


def test_bind_mode_never_shows_fabricated_dnssec(bind_admin, monkeypatch):
    dnssec.reset_cache()
    monkeypatch.setattr(dnssec, "read_state", lambda layout, zone, **_options: {"enabled": None, "simulated": False})
    state = bind_admin.get("/api/dnssec").get_json()["data"]
    assert state["enabled"] is None
    assert state["simulated"] is False
    assert "ds_record" not in state and "ksk_tag" not in state
    assert [zone["dnssec_enabled"] for zone in bind_admin.get("/api/zones").get_json()["data"]] == [None, False]
    dnssec.reset_cache()


def test_bind_mode_asks_bind_instead_of_inventing_answers(bind_app, bind_admin):
    asked = []

    def transport(query, server, timeout):
        asked.append((query.question[0].name.to_text(), server))
        return fake_transport(query, server, timeout)

    bind_app.config["DNS_TRANSPORT"] = transport
    with bind_app.app_context():  # bind mode starts with no sample names: store a downloaded feed entry
        policies.replace_category_list(get_db(), "phishing", ["phishing-bank.net"], now=1)
    local = bind_admin.post("/api/query", json={"domain": "www.lab.local"}).get_json()["data"]
    flagged = bind_admin.post("/api/query", json={"domain": DGA}).get_json()["data"]
    listed = bind_admin.post("/api/query", json={"domain": "phishing-bank.net"}).get_json()["data"]
    assert [server for _, server in asked] == ["127.0.0.1"] * 3
    assert local["served_by"] == flagged["served_by"] == "bind"
    # a fresh ML detection reaches BIND's response-policy zone only after the log ingestor has seen it
    assert flagged["status"] == "resolved"
    assert flagged["policy"]["action"] == "blocked" and flagged["policy"]["enforced"] is False
    assert listed["policy"]["source"] == "feed" and listed["policy"]["enforced"] is True
    with bind_app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM query_log").fetchone()[0] == 0


def test_help_and_settings_describe_the_bind_integration_that_exists(admin):
    pages = {path: admin.get(path).get_data(as_text=True) for path in ("/help", "/settings")}
    for text in pages.values():
        assert "once the BIND integration is active" not in text
    assert "Planned" not in pages["/help"] and "read-only mode" not in pages["/help"]
    assert "dnsctl stats --today" not in pages["/help"] and "rndc" in pages["/help"]


@pytest.mark.parametrize("legacy, enabled", [(False, False), (True, True)])
def test_legacy_ml_auto_block_setting_is_migrated(conn, config, legacy, enabled):
    settings.put(conn, "ml_auto_block", legacy)
    bootstrap(conn, config, now=now_ts())
    assert settings.get(conn, "ml_auto_block") is None
    assert ("ml" in policies.load_snapshot(conn).enabled) is enabled


def test_query_tester_is_rate_limited(app, admin):
    state = app.extensions["sentinel"]
    app.extensions["sentinel"] = dataclasses.replace(
        state, limiters=dataclasses.replace(state.limiters, query=RateLimiter(2, 60)))
    for _ in range(2):
        assert admin.post("/api/query", json={"domain": "www.lab.local"}).status_code == 200
    blocked = admin.post("/api/query", json={"domain": "www.lab.local"})
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_only_admin_queries_reach_the_log(viewer, admin, conn):
    def count():
        return conn.execute("SELECT COUNT(*) FROM query_log").fetchone()[0]

    before = count()
    assert viewer.post("/api/query", json={"domain": "phishing-bank.net"}).status_code == 200
    assert count() == before
    assert admin.post("/api/query", json={"domain": "phishing-bank.net"}).status_code == 200
    assert count() == before + 1


def test_viewers_do_not_get_host_details(viewer, admin):
    assert "python" not in viewer.get("/api/system").get_json()["data"]
    assert "python" in admin.get("/api/system").get_json()["data"]


def test_ml_category_is_the_single_auto_block_switch(app, admin):
    app.config["DNS_TRANSPORT"] = fake_transport
    assert admin.post("/api/query", json={"domain": DGA}).get_json()["data"]["status"] == "blocked"
    saved = admin.put("/api/policies/ml", json={"threshold": 0.85, "auto_block": False}).get_json()["data"]
    assert saved["auto_block"] is False
    overview = admin.get("/api/policies").get_json()["data"]
    assert next(c for c in overview["categories"] if c["key"] == "ml")["enabled"] is False
    assert admin.post("/api/query", json={"domain": DGA}).get_json()["data"]["status"] == "resolved"
    assert admin.patch("/api/policies/categories/ml", json={"enabled": True}).status_code == 200
    assert admin.get("/api/policies").get_json()["data"]["ml"]["auto_block"] is True


def test_rule_can_be_replaced_atomically(admin):
    payload = {"domain": "bitcoin-doubler.biz", "action": "allow", "note": "false positive"}
    assert admin.post("/api/policies/rules", json=payload).status_code == 422
    replaced = admin.post("/api/policies/rules", json={**payload, "replace": True})
    assert replaced.status_code == 201
    rules = [r for r in admin.get("/api/policies").get_json()["data"]["rules"] if r["domain"] == "bitcoin-doubler.biz"]
    assert [r["action"] for r in rules] == ["allow"]


def test_private_files_are_created_exclusively(tmp_path):
    target = tmp_path / "secret.txt"
    write_private_file(target, "value")
    assert target.read_text(encoding="utf-8") == "value"
    with pytest.raises(FileExistsError):
        write_private_file(target, "other")
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o600


def test_generated_admin_password_must_be_changed(tmp_path):
    cfg = Config(mode="demo", db_path=tmp_path / "fresh.db", secret_key="f" * 40, simulate=False,
                 seed_history=False, background_jobs=False)
    app = create_app(cfg)
    credentials = (tmp_path / INITIAL_PASSWORD_FILE).read_text(encoding="utf-8")
    assert credentials.startswith("username: admin")
    with app.app_context():
        from web.state import get_db
        found = users.get_credentials(get_db(), "admin")
    assert found[0].must_change_password is True


def run_env(tmp_path, **extra):
    return {
        "SENTINEL_INSTANCE_DIR": str(tmp_path), "SENTINEL_SECRET_KEY": "s" * 40,
        "SENTINEL_SIMULATE": "0", "SENTINEL_SEED_HISTORY": "0", "SENTINEL_BACKGROUND_JOBS": "0",
        "SENTINEL_ADMIN_PASSWORD": ADMIN_PASSWORD, **extra,
    }


def test_run_refuses_plain_http_on_the_network(tmp_path, monkeypatch):
    served = []
    monkeypatch.setattr(run, "serve", lambda app, **kwargs: served.append(kwargs))
    assert run.main(env=run_env(tmp_path, SENTINEL_HOST="0.0.0.0")) == 2
    assert served == []
    assert run.main(env=run_env(tmp_path, SENTINEL_HOST="0.0.0.0", SENTINEL_ALLOW_INSECURE_HTTP="1")) == 0
    assert served[0]["host"] == "0.0.0.0"


def test_run_serves_loopback_with_waitress(tmp_path, monkeypatch):
    served = []
    monkeypatch.setattr(run, "serve", lambda app, **kwargs: served.append(kwargs))
    assert run.main(env=run_env(tmp_path)) == 0
    assert served[0]["host"] == "127.0.0.1" and "Werkzeug" not in served[0]["ident"]


def test_waitress_caps_request_bodies_and_idle_clients(config):
    options = run.serve_options(config)
    assert 64 * 1024 <= options["max_request_body_size"] <= 256 * 1024
    assert options["channel_timeout"] <= 60
    assert "trusted_proxy" not in options
    Adjustments(**options)  # waitress understands every option


def test_proxy_headers_are_trusted_only_from_the_configured_proxy(config):
    adjustments = Adjustments(**run.serve_options(dataclasses.replace(config, trusted_proxy="127.0.0.1")))
    assert adjustments.trusted_proxy == "127.0.0.1"
    assert adjustments.trusted_proxy_count == 1
    assert adjustments.trusted_proxy_headers == {"x-forwarded-for", "x-forwarded-proto"}
    assert adjustments.clear_untrusted_proxy_headers is True


def test_only_the_instance_directory_is_made_private(tmp_path, monkeypatch):
    hardened = []
    monkeypatch.setattr(config_module, "harden_directory", hardened.append)
    shared = tmp_path / "shared"
    load_config(run_env(tmp_path / "instance", SENTINEL_DB=str(shared / "s.db")))
    assert hardened == [tmp_path / "instance"]
    assert shared.is_dir()


def test_a_directory_that_cannot_be_made_private_is_only_a_warning(tmp_path, monkeypatch, caplog):
    def denied(*_args, **_kwargs):
        raise PermissionError("not the owner")

    monkeypatch.setattr(config_module, "_restrict_windows_acl", denied)
    monkeypatch.setattr(Path, "chmod", denied)
    config_module.harden_directory(tmp_path / "private")
    assert (tmp_path / "private").is_dir()
    assert "Could not make" in caplog.text


def test_trusted_proxy_setting_is_validated(tmp_path):
    assert load_config(run_env(tmp_path, SENTINEL_TRUSTED_PROXY="0:0:0:0:0:0:0:1")).trusted_proxy == "::1"
    assert load_config(run_env(tmp_path)).trusted_proxy is None
    with pytest.raises(ValueError, match="SENTINEL_TRUSTED_PROXY"):
        load_config(run_env(tmp_path, SENTINEL_TRUSTED_PROXY="proxy.lab.local"))


def test_login_events_show_the_real_client_behind_the_proxy(app, config, conn):
    options = run.serve_options(dataclasses.replace(config, trusted_proxy="127.0.0.1"))
    app.wsgi_app = proxy_headers_middleware(
        app.wsgi_app, trusted_proxy=options["trusted_proxy"], trusted_proxy_count=1,
        trusted_proxy_headers=options["trusted_proxy_headers"])
    via_proxy, direct = app.test_client(), app.test_client()
    # the proxy appends the real peer; a client-supplied entry on the left must be ignored
    via_proxy.environ_base.update(REMOTE_ADDR="127.0.0.1", HTTP_X_FORWARDED_FOR="10.6.6.6, 192.168.56.77")
    direct.environ_base.update(REMOTE_ADDR="192.168.56.5", HTTP_X_FORWARDED_FOR="10.6.6.6")
    login(via_proxy, "admin", "wrong-password-1")
    login(direct, "admin", "wrong-password-1")
    ips = [row[0] for row in conn.execute("SELECT ip FROM login_events ORDER BY id")]
    assert ips == ["192.168.56.77", "192.168.56.5"]


def test_absurdly_nested_json_is_a_validation_error(admin):
    response = admin.raw.post("/api/policies/rules", data="[" * 60_000, content_type="application/json",
                              headers=admin._headers())
    assert response.status_code == 422
    assert response.get_json()["success"] is False


@pytest.mark.parametrize("url", ["/api/records/{}", "/api/users/{}", "/api/policies/rules/{}"])
def test_out_of_range_ids_are_not_found(admin, url):
    for row_id in ("9" * 30, "0"):
        response = admin.delete(url.format(row_id))
        assert response.status_code == 404
        assert response.get_json()["success"] is False
    assert admin.put("/api/records/" + "9" * 30, json={"type": "A", "name": "x", "value": "192.168.56.9"}).status_code == 404

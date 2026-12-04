"""Browser end-to-end tests (headless Edge / Chromium via Playwright).

Skipped automatically when Playwright or a Chromium-based browser is not available.
Run only these:  python -m pytest -m e2e
"""
import threading

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
from werkzeug.serving import make_server  # noqa: E402

from dnscore.config import Config  # noqa: E402
from web import create_app  # noqa: E402

pytestmark = pytest.mark.e2e
PASSWORD = "e2e-pass-123"
PAGES = {
    "/": "DNS FIREWALL DASHBOARD", "/policies": "SECURITY POLICIES", "/analytics": "TRAFFIC ANALYTICS",
    "/threats": "THREAT LOG", "/domains": "DOMAIN RECORDS", "/query": "QUERY TESTER",
    "/users": "USERS & TRAFFIC", "/settings": "SYSTEM SETTINGS", "/help": "HELP & DOCUMENTATION",
}


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    cfg = Config(mode="demo", db_path=tmp_path_factory.mktemp("e2e") / "e2e.db", secret_key="e2e-secret",
                 simulate=False, seed_history=True, background_jobs=False, admin_password=PASSWORD)
    server = make_server("127.0.0.1", 0, create_app(cfg), threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as playwright:
        instance = None
        for options in ({"channel": "msedge"}, {"channel": "chrome"}, {}):
            try:
                instance = playwright.chromium.launch(headless=True, **options)
                break
            except sync_api.Error:
                continue
        if instance is None:
            pytest.skip("No Chromium-based browser available for Playwright")
        yield instance
        instance.close()


@pytest.fixture
def page(browser, live_server):
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    tab = context.new_page()
    errors = []
    tab.on("pageerror", lambda error: None if "Transition was aborted" in str(error) else errors.append(str(error)))
    tab.goto(f"{live_server}/login")
    tab.fill("input[name=username]", "admin")
    tab.fill("input[name=password]", PASSWORD)
    tab.click("button[type=submit]")
    tab.wait_for_url(f"{live_server}/")
    yield tab
    context.close()
    assert errors == [], f"JavaScript errors: {errors}"


def test_dashboard_shows_live_data(page):
    expect = sync_api.expect
    expect(page.locator("#stat-queries")).not_to_have_text("0")
    expect(page.locator("#threat-list .threat-domain").first).to_be_visible()
    expect(page.locator(".status-card[data-key]")).to_have_count(3)
    expect(page.locator("#status-text")).to_have_text("ACTIVE")


def test_every_page_renders(page, live_server):
    for path, title in PAGES.items():
        page.goto(f"{live_server}{path}")
        sync_api.expect(page.locator(".page-title")).to_have_text(title)


def test_query_tester_keeps_the_newest_result_when_an_older_answer_arrives_late(page, live_server):
    held = []
    page.route("**/api/query", lambda route: held.append(route) if not held else route.continue_())
    page.goto(f"{live_server}/query")
    page.click("#examples [data-domain='phishing-bank.net']")   # its answer is held back
    page.click("#examples [data-domain='www.lab.local']")
    sync_api.expect(page.locator(".result-word")).to_have_text("RESOLVED")
    held[0].continue_()                                          # the older answer arrives last
    page.wait_for_timeout(1000)
    sync_api.expect(page.locator(".result-word")).to_have_text("RESOLVED")
    sync_api.expect(page.locator(".result")).to_contain_text("www.lab.local")


def test_query_tester_blocks_phishing(page, live_server):
    page.goto(f"{live_server}/query")
    page.click("#examples [data-domain='phishing-bank.net']")
    sync_api.expect(page.locator(".result-word")).to_have_text("BLOCKED")
    page.click("#examples [data-domain='www.lab.local']")
    sync_api.expect(page.locator(".result-word")).to_have_text("RESOLVED")
    sync_api.expect(page.locator(".result")).to_contain_text("192.168.56.20")


def test_add_and_delete_record(page, live_server):
    expect = sync_api.expect
    page.goto(f"{live_server}/domains")
    expect(page.locator("#records-body tr[data-id]").first).to_be_visible()
    page.click("#add-record-btn")
    page.fill("#record-form input[name=name]", "e2e-host")
    page.fill("#record-form input[name=value]", "192.168.56.99")
    page.click(".modal-foot .btn-primary")
    row = page.locator("#records-body tr", has_text="e2e-host")
    expect(row).to_have_count(1)
    row.locator("[data-delete]").click()
    page.click(".modal-foot .btn-danger")
    expect(row).to_have_count(0)


def test_unblock_replaces_custom_block_rule(page, live_server):
    expect = sync_api.expect
    domain = "bitcoin-doubler.biz"  # blocked by a demo custom rule, so Unblock must replace that rule
    page.goto(f"{live_server}/query")
    page.fill("#query-form input[name=domain]", domain)
    page.click("#query-submit")
    expect(page.locator(".result-word")).to_have_text("BLOCKED")  # admin queries are logged as threats
    page.goto(f"{live_server}/threats")
    page.fill("#filters input[name=q]", domain)
    page.locator("#threat-body tr[data-id]", has_text=domain).first.locator("[data-unblock]").click()
    page.click(".modal-foot .btn-primary")
    expect(page.locator(".toast-success")).to_contain_text(f"{domain} is now allowed")
    page.goto(f"{live_server}/policies")
    rule = page.locator("#rules-body tr", has_text=domain)
    expect(rule).to_have_count(1)
    expect(rule).to_contain_text("ALLOW")


def test_threat_row_opens_details_window(page, live_server):
    expect = sync_api.expect
    page.goto(f"{live_server}/threats")
    page.locator("#threat-body tr[data-id] td").nth(2).click()
    modal = page.locator(".modal")
    expect(modal).to_contain_text("In: the lookup")
    expect(modal).to_contain_text("Out: Sentinel's answer")
    expect(modal).to_contain_text("Real IP addresses of")
    expect(page.locator("#details-ips")).not_to_contain_text("Looking up", timeout=10000)


def test_category_list_looks_up_ip_addresses(page, live_server):
    expect = sync_api.expect
    page.goto(f"{live_server}/policies")
    page.locator(".cat-card[data-key='phishing'] [data-view]").click()
    first = page.locator("#dl-body tr[data-domain]").first
    expect(first).to_be_visible()
    first.click()
    expect(first.locator(".dl-ips")).not_to_contain_text("click to look up")


def test_users_page_opens_a_traffic_report(page, live_server):
    expect = sync_api.expect
    page.goto(f"{live_server}/users")
    expect(page.locator("#kpi-users")).not_to_have_text("0")
    page.locator("#clients-body tr[data-index]").first.click()
    report = page.locator("#report")
    expect(report).to_contain_text("Query traffic")
    expect(report).to_contain_text("Blocked categories")
    expect(page.locator("#report-chart")).to_be_visible()


def test_settings_holds_accounts_and_audit(page, live_server):
    expect = sync_api.expect
    page.goto(f"{live_server}/settings")
    expect(page.locator("#users-body tr").first).to_contain_text("admin")
    expect(page.locator("#password-form")).to_be_visible()
    expect(page.locator("#audit-body")).to_be_attached()

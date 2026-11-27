"""bind mode: parsing BIND's query/rpz log, rpz correlation, the file cursor, ML auto-block and the worker."""
from __future__ import annotations

import logging
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest

import web
from dnscore import db
from dnscore.bind import logs
from dnscore.bind.logs import BindLogIngestor, IngestResult, QueryLine, RpzRewrite, parse_line
from dnscore.config import BindLayout, Config
from dnscore.repositories import policies, settings
from dnscore.services.bootstrap import bootstrap

FIXTURES = Path(__file__).with_name("fixtures")
# Written by a real named 9.20.24 (querylog yes; categories queries + rpz in one channel with
# print-time/print-category/print-severity yes) for dig queries: A, AAAA, MX, TCP, IPv6, an RPZ
# NXDOMAIN / wildcard / PASSTHRU / NODATA / DROP, a CNAME into a blocked name, NXDOMAIN, RD=0.
BIND_920 = FIXTURES / "bind-9.20-queries.log"
VIEWS_920 = FIXTURES / "bind-9.20-views.log"  # the same named with a view "lan"
BIND_918 = FIXTURES / "bind-9.18-queries.log"  # hand-written in the 9.18 layout of docs/BIND_INTEGRATION.md
NOW = 1_792_922_400
DGA = "xk2j9q7vbn4zt.biz"  # heuristic-v0 score 0.9852
PHISHY = "secure-login-verify.example"  # score 0.9672


def local_ts(*parts: int) -> int:
    return int(datetime(*parts).timestamp())  # print-time writes the server's local time


def query_line(at: str, domain: str, qtype: str = "A", client: str = "192.168.56.101") -> str:
    return (f"25-Oct-2026 {at} queries: info: client @0x7f2c {client}#41234 ({domain}): "
            f"query: {domain} IN {qtype} +E(0)K (192.168.56.10)")


def rpz_line(at: str, domain: str, qtype: str = "A", client: str = "192.168.56.101",
             policy: str = "NXDOMAIN", matched: str | None = None) -> str:
    name = matched or domain
    return (f"25-Oct-2026 {at} rpz: info: client @0x7f2c {client}#41234 ({domain}): "
            f"rpz QNAME {policy} rewrite {name}/{qtype}/IN via {name}.rpz.local")


def lines_of(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


@pytest.fixture
def bind_config(tmp_path: Path) -> Config:
    return Config(mode="bind", db_path=tmp_path / "bind.db", secret_key="test-secret-key", simulate=False,
                  seed_history=False, background_jobs=False, admin_password="lab-secret-123",
                  bind=BindLayout(log_file=tmp_path / "queries.log"))


@pytest.fixture
def bconn(bind_config: Config):
    conn = db.connect(bind_config.db_path)
    db.init_schema(conn)
    bootstrap(conn, bind_config, now=NOW)
    policies.seed_blocklist(conn, {"malware": ["bad.example"]})
    yield conn
    conn.close()


def stored(conn) -> list[dict]:
    return [dict(row) for row in conn.execute("SELECT * FROM query_log ORDER BY id")]


def ingest(conn, lines: list[str], *, anonymize: bool = False) -> IngestResult:
    return logs.ingest_lines(conn, lines, snapshot=policies.load_snapshot(conn), anonymize=anonymize)


def blocklist(conn) -> dict[str, str]:
    return {row["domain"]: row["category"] for row in conn.execute("SELECT domain, category FROM blocklist")}


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# ---------- parsing ----------

def test_parses_every_line_bind_920_wrote():
    events = [parse_line(line) for line in lines_of(BIND_920)]
    assert None not in events
    assert sum(isinstance(e, QueryLine) for e in events) == 17
    assert sum(isinstance(e, RpzRewrite) for e in events) == 6
    assert events[0] == QueryLine(ts=local_ts(2026, 10, 25, 15, 57, 17), client_ip="127.0.0.1",
                                  domain="www.example", qtype="A")


def test_ipv6_tcp_and_mixed_case_queries():
    events = [parse_line(line) for line in lines_of(BIND_920)]
    tcp, ipv6, mixed = events[10], events[11], events[21]
    assert (tcp.domain, tcp.client_ip) == ("www.example", "127.0.0.1")
    assert (ipv6.client_ip, ipv6.qtype) == ("::1", "A")
    assert mixed.domain == "www.example"
    assert events[3] == QueryLine(ts=local_ts(2026, 10, 25, 15, 57, 18), client_ip="127.0.0.1",
                                  domain="example", qtype="MX")


def test_rewrites_keep_the_query_name_the_client_asked_for():
    events = [parse_line(line) for line in lines_of(BIND_920)]
    alias = events[19]
    assert (alias.domain, alias.matched, alias.policy) == ("alias.example", "bad.example", "NXDOMAIN")
    assert alias.blocks and alias.rcode == "NXDOMAIN"
    nodata, drop = events[15], events[17]
    assert (nodata.policy, nodata.blocks, nodata.rcode) == ("NODATA", True, "NOERROR")
    assert (drop.policy, drop.blocks, drop.rcode) == ("DROP", True, "NXDOMAIN")
    assert events[13] == RpzRewrite(ts=local_ts(2026, 10, 25, 15, 57, 18), client_ip="::1", domain="bad.example",
                                    matched="bad.example", qtype="AAAA", policy="NXDOMAIN")


def test_view_prefixes_are_understood():
    events = [parse_line(line) for line in lines_of(VIEWS_920)]
    assert [type(e).__name__ for e in events] == ["QueryLine", "QueryLine", "RpzRewrite", "QueryLine"]
    assert events[2].domain == "bad.example" and events[2].blocks
    assert (events[3].client_ip, events[3].domain) == ("::1", "www.lab.local")


def test_bind_918_layout_tsig_ecs_passthru_and_noise():
    events = [parse_line(line) for line in lines_of(BIND_918)]
    assert events[0] == QueryLine(ts=local_ts(2026, 10, 25, 15, 3, 7), client_ip="192.168.56.101",
                                  domain="bad.example", qtype="A")
    assert events[1].blocks and events[1].client_ip == "192.168.56.101"
    assert (events[2].client_ip, events[2].domain) == ("192.168.56.102", "www.lab.local")
    assert (events[3].client_ip, events[3].domain, events[3].qtype) == ("fd00:56::101", "mail.example.com", "MX")
    assert events[4].policy == "PASSTHRU" and not events[4].blocks
    assert events[5:] == [None] * 6


@pytest.mark.parametrize("line", [
    "",
    "   ",
    "garbage",
    "25-Oct-2026 15:03:07.120 queries: info: client @0x1 192.168.56.101#1 (a.example): query: a.example IN",
    "25-Foo-2026 15:03:07.120 queries: info: client @0x1 192.168.56.101#1 (a.example): query: a.example IN A + (x)",
    "31-Feb-2026 15:03:07.120 queries: info: client @0x1 192.168.56.101#1 (a.example): query: a.example IN A + (x)",
    "25-Oct-2026 15:03:07.120 queries: info: client @0x1 10.0.0.300#1 (a.example): query: a.example IN A + (x)",
    "25-Oct-2026 15:03:07.120 rpz: info: client @0x1 10.0.0.3#1 (a.example): rpz QNAME BOGUS rewrite a.example/A/IN via x",
    "25-Oct-2026 15:03:07.120 rpz: info: client @0x1 10.0.0.3#1 (a.example): rpz QNAME NXDOMAIN rewrite a.example via x",
    "25-Oct-2026 15:03:07.120 queries: info: client @0x1 10.0.0.3#1 (a.example): query: " + "a" * 9000 + " IN A + (x)",
    "25-Oct-2026 15:03:07.120 queries: info: client @0x1 10.0.0.3#1 (a\x00b): query: a\x00b IN A + (x)",
    "�� binary \x00\x01 junk",
])
def test_unrecognised_lines_are_skipped(line):
    assert parse_line(line) is None


@pytest.mark.parametrize("stamp", [
    "2026-10-25T15:03:07.120", "2026-10-25T15:03:07.120+06:00", "2026-10-25T09:03:07.120Z",
])
def test_iso8601_print_time(stamp):
    event = parse_line(f"{stamp} queries: info: client @0x1 10.0.0.3#1 (a.example): query: a.example IN A + (x)")
    expected = int(datetime.fromisoformat(stamp).timestamp())
    assert event == QueryLine(ts=expected, client_ip="10.0.0.3", domain="a.example", qtype="A")


def test_trailing_dot_root_and_unknown_types():
    trailing = parse_line(query_line("15:00:00.000", "Example.ORG.", qtype="type65534"))
    assert (trailing.domain, trailing.qtype) == ("example.org", "TYPE65534")
    assert parse_line(query_line("15:00:00.000", ".", qtype="NS")).domain == "."
    mapped = parse_line(query_line("15:00:00.000", "a.example", client="::ffff:192.168.56.7"))
    assert mapped.client_ip == "192.168.56.7"


# ---------- storing and rpz correlation ----------

def test_real_log_rows_and_blocks(bconn):
    result = ingest(bconn, lines_of(BIND_920))
    assert result == IngestResult(queries=17, blocked=6, skipped=0, ml_listed=0)
    rows = stored(bconn)
    assert len(rows) == 17
    assert {(r["measured"], r["cached"], r["response_ms"]) for r in rows} == {(0, 0, 0.0)}
    blocked = [(r["domain"], r["qtype"], r["rcode"], r["category"], r["source"], r["severity"])
               for r in rows if r["action"] == "blocked"]
    assert blocked == [
        ("bad.example", "A", "NXDOMAIN", "malware", "feed", "high"),
        ("x.bad.example", "A", "NXDOMAIN", "malware", "feed", "high"),
        ("bad.example", "AAAA", "NXDOMAIN", "malware", "feed", "high"),
        ("nodata.example", "A", "NOERROR", "other", "policy", "low"),
        ("drop.example", "A", "NXDOMAIN", "other", "policy", "low"),
        ("alias.example", "A", "NXDOMAIN", "malware", "feed", "high"),
    ]
    allowed = rows[-1]  # the non-recursive query: RPZ does not apply, BIND answered it
    assert (allowed["domain"], allowed["action"], allowed["rcode"]) == ("bad.example", "allowed", "NOERROR")
    assert {r["client_ip"] for r in rows} == {"127.0.0.1", "::1"}


def test_rewrite_matches_a_query_stored_by_an_earlier_batch(bconn):
    ingest(bconn, [query_line("15:00:00.100", "bad.example")])
    result = ingest(bconn, [rpz_line("15:00:01.900", "bad.example")])
    assert result == IngestResult(queries=0, blocked=1)
    assert [(r["action"], r["source"]) for r in stored(bconn)] == [("blocked", "feed")]


def test_rewrite_without_its_query_line_inserts_a_blocked_row(bconn):
    ingest(bconn, [rpz_line("15:00:01.000", "bad.example", qtype="AAAA")])
    row = stored(bconn)[0]
    assert (row["action"], row["qtype"], row["category"], row["measured"]) == ("blocked", "AAAA", "malware", 0)
    assert row["ts"] == local_ts(2026, 10, 25, 15, 0, 1)


def test_rewrite_far_from_the_query_does_not_touch_it(bconn):
    ingest(bconn, [query_line("15:00:00.000", "bad.example"), rpz_line("15:00:30.000", "bad.example")])
    assert [r["action"] for r in stored(bconn)] == ["allowed", "blocked"]


def test_repeated_queries_are_each_blocked_once(bconn):
    ingest(bconn, [query_line("15:00:00.000", "bad.example"), query_line("15:00:00.500", "bad.example"),
                   rpz_line("15:00:00.600", "bad.example"), rpz_line("15:00:00.700", "bad.example")])
    assert [r["action"] for r in stored(bconn)] == ["blocked", "blocked"]


def test_passthru_other_clients_and_types_leave_rows_allowed(bconn):
    ingest(bconn, [
        query_line("15:00:00.000", "ok.bad.example"),
        rpz_line("15:00:00.001", "ok.bad.example", policy="PASSTHRU"),
        query_line("15:00:01.000", "bad.example", client="192.168.56.102"),
        query_line("15:00:01.000", "bad.example", qtype="MX"),
        rpz_line("15:00:01.002", "bad.example"),
    ])
    assert [(r["client_ip"], r["qtype"], r["action"]) for r in stored(bconn)] == [
        ("192.168.56.101", "A", "allowed"), ("192.168.56.102", "A", "allowed"),
        ("192.168.56.101", "MX", "allowed"), ("192.168.56.101", "A", "blocked"),
    ]


def test_blocklist_entries_from_the_ml_detector_are_labelled_ml(bconn):
    policies.seed_blocklist(bconn, {"ml": [DGA]})
    ingest(bconn, [query_line("15:00:00.000", DGA), rpz_line("15:00:00.001", DGA)])
    row = stored(bconn)[0]
    assert (row["action"], row["category"], row["source"], row["severity"]) == ("blocked", "ml", "ml", "critical")
    assert row["confidence"] == pytest.approx(0.9852)


def test_custom_block_rules_are_labelled_policy(bconn):
    policies.create_rule(bconn, domain="casino.example", action="block", category="gaming", note="",
                         username="admin", now=NOW)
    ingest(bconn, [query_line("15:00:00.000", "www.casino.example"), rpz_line("15:00:00.001", "www.casino.example")])
    row = stored(bconn)[0]
    assert (row["category"], row["source"], row["severity"]) == ("gaming", "policy", "low")


def test_client_addresses_are_anonymised_before_matching(bconn):
    ingest(bconn, [query_line("15:00:00.000", "bad.example", client="192.168.56.101"),
                   rpz_line("15:00:00.001", "bad.example", client="192.168.56.101"),
                   query_line("15:00:00.002", "www.example", client="fd00:56::20")], anonymize=True)
    assert [(r["client_ip"], r["action"]) for r in stored(bconn)] == [
        ("192.168.56.0", "blocked"), ("fd00:56::", "allowed"),
    ]


# ---------- cursor, rotation and the worker's poll ----------

def write(path: Path, lines: list[str], *, mode: str = "w", end: str = "\n") -> None:
    with path.open(mode, encoding="utf-8", newline="") as handle:
        handle.write("\n".join(lines) + end)


def test_cursor_resumes_and_waits_for_complete_lines(bconn, bind_config):
    log_file = bind_config.bind.log_file
    first = [query_line("15:00:00.000", "a.example"), query_line("15:00:01.000", "b.example")]
    last = query_line("15:00:02.000", "c.example")
    write(log_file, first)
    write(log_file, [last[:70]], mode="a", end="")  # BIND is still writing this line
    ingestor = BindLogIngestor(bind_config.db_path, log_file)
    assert ingestor.poll(bconn).queries == 2
    cursor = settings.get(bconn, logs.CURSOR_KEY)
    assert cursor == {"inode": log_file.stat().st_ino, "offset": len("\n".join(first) + "\n")}
    write(log_file, [last[70:]], mode="a")
    assert ingestor.poll(bconn).queries == 1
    assert ingestor.poll(bconn) == IngestResult()
    assert [r["domain"] for r in stored(bconn)] == ["a.example", "b.example", "c.example"]


def test_rotation_and_truncation_restart_at_offset_zero(bconn, bind_config):
    log_file = bind_config.bind.log_file
    write(log_file, [query_line("15:00:00.000", f"host{i}.example") for i in range(3)])
    ingestor = BindLogIngestor(bind_config.db_path, log_file)
    assert ingestor.poll(bconn).queries == 3
    log_file.rename(log_file.with_name("queries.log.0"))  # BIND's own rotation: a new file (new inode)
    write(log_file, [query_line("15:01:00.000", f"new{i}.example") for i in range(5)])
    assert ingestor.poll(bconn).queries == 5
    write(log_file, [query_line("15:02:00.000", "after-truncate.example")])  # copytruncate
    assert ingestor.poll(bconn).queries == 1
    assert stored(bconn)[-1]["domain"] == "after-truncate.example"


def test_missing_log_file_is_tolerated(bconn, bind_config, caplog):
    ingestor = BindLogIngestor(bind_config.db_path, bind_config.bind.log_file)
    with caplog.at_level(logging.WARNING, logger="dnscore.bind.logs"):
        assert ingestor.poll(bconn) == IngestResult()
        assert ingestor.poll(bconn) == IngestResult()
    assert len([r for r in caplog.records if "does not exist" in r.getMessage()]) == 1
    assert settings.get(bconn, logs.CURSOR_KEY) is None


def test_reads_in_bounded_chunks_without_losing_lines(bconn, bind_config):
    log_file = bind_config.bind.log_file
    write(log_file, [query_line("15:00:00.000", f"host{i}.example") for i in range(40)])
    ingestor = BindLogIngestor(bind_config.db_path, log_file, chunk_bytes=300)
    total = ingestor.poll(bconn)
    while total.queries < 40:
        result = ingestor.poll(bconn)
        assert result.queries, "a poll made no progress"
        total = total + result
    assert [r["domain"] for r in stored(bconn)] == [f"host{i}.example" for i in range(40)]


def test_a_line_longer_than_a_chunk_is_skipped(bconn, bind_config):
    log_file = bind_config.bind.log_file
    write(log_file, ["x" * 1000, query_line("15:00:00.000", "after.example")])
    ingestor = BindLogIngestor(bind_config.db_path, log_file, chunk_bytes=400)
    for _ in range(5):
        ingestor.poll(bconn)
    assert [r["domain"] for r in stored(bconn)] == ["after.example"]


def test_corrupt_cursor_restarts_from_the_beginning(bconn, bind_config):
    log_file = bind_config.bind.log_file
    write(log_file, [query_line("15:00:00.000", "a.example")])
    settings.put(bconn, logs.CURSOR_KEY, {"inode": "x", "offset": -5})
    assert BindLogIngestor(bind_config.db_path, log_file).poll(bconn).queries == 1


def test_poll_anonymises_when_the_setting_is_on(bconn, bind_config):
    settings.put(bconn, "anonymize_clients", True)
    write(bind_config.bind.log_file, [query_line("15:00:00.000", "a.example", client="192.168.56.77")])
    BindLogIngestor(bind_config.db_path, bind_config.bind.log_file).poll(bconn)
    assert stored(bconn)[0]["client_ip"] == "192.168.56.0"


# ---------- ML auto-block ----------

def test_ml_auto_block_lists_flagged_names_and_notifies(bconn, bind_config):
    calls = []
    write(bind_config.bind.log_file, [query_line("15:00:00.000", DGA), query_line("15:00:00.100", DGA),
                                      query_line("15:00:00.200", "www.example")])
    ingestor = BindLogIngestor(bind_config.db_path, bind_config.bind.log_file,
                               on_blocklist_change=lambda: calls.append(1))
    assert ingestor.poll(bconn).ml_listed == 1
    assert blocklist(bconn)[DGA] == "ml"
    assert "www.example" not in blocklist(bconn)
    assert [r["action"] for r in stored(bconn)] == ["allowed"] * 3  # BIND answered; the next query is blocked
    assert calls == [1]


def test_ml_auto_block_skips_names_it_must_not_list(bconn):
    policies.create_rule(bconn, domain=DGA, action="allow", category="other", note="", username="admin", now=NOW)
    policies.seed_blocklist(bconn, {"phishing": ["paypa1-account-verify.top"]})  # score 0.9948, feed disabled
    policies.set_category_enabled(bconn, "phishing", False)
    with bconn:  # a local zone whose name looks generated (www.<zone> scores 0.997)
        bconn.execute("INSERT INTO zones (name, kind, serial, updated_at) VALUES ('zq8x7c6v5b4n3m2.info', "
                      "'forward', 1, 0)")
    names = [DGA, "www.zq8x7c6v5b4n3m2.info", "paypa1-account-verify.top", "google.com"]
    assert ingest(bconn, [query_line("15:00:00.000", name) for name in names]).ml_listed == 0
    listed = blocklist(bconn)  # bind mode also starts with the bundled category lists
    assert DGA not in listed and "www.zq8x7c6v5b4n3m2.info" not in listed and "google.com" not in listed
    assert listed["paypa1-account-verify.top"] == "phishing"


def test_ml_auto_block_follows_the_switch_and_threshold(bconn):
    policies.set_category_enabled(bconn, "ml", False)
    assert ingest(bconn, [query_line("15:00:00.000", DGA)]).ml_listed == 0
    policies.set_category_enabled(bconn, "ml", True)
    settings.put(bconn, "ml_threshold", 0.99)
    assert ingest(bconn, [query_line("15:00:01.000", DGA)]).ml_listed == 0
    settings.put(bconn, "ml_threshold", 0.95)
    assert ingest(bconn, [query_line("15:00:02.000", DGA), query_line("15:00:02.000", PHISHY)]).ml_listed == 2


def test_blocklist_callback_runs_at_most_every_30_seconds(bconn, bind_config):
    calls, clock = [], FakeClock()
    log_file = bind_config.bind.log_file
    ingestor = BindLogIngestor(bind_config.db_path, log_file, on_blocklist_change=lambda: calls.append(clock.now),
                               clock=clock)
    write(log_file, [query_line("15:00:00.000", DGA)])
    ingestor.poll(bconn)
    clock.now += 10
    write(log_file, [query_line("15:00:10.000", PHISHY)], mode="a")
    ingestor.poll(bconn)
    clock.now += 19
    ingestor.poll(bconn)
    assert calls == [1000.0]
    clock.now += 2  # 31 s after the first call: the pending change is published without new log lines
    ingestor.poll(bconn)
    clock.now += 60
    ingestor.poll(bconn)
    assert calls == [1000.0, 1031.0]


def test_failing_callback_is_logged_and_retried(bconn, bind_config, caplog):
    attempts, clock = [], FakeClock()

    def flaky() -> None:
        attempts.append(clock.now)
        if len(attempts) == 1:
            raise RuntimeError("rndc: connection refused")

    log_file = bind_config.bind.log_file
    write(log_file, [query_line("15:00:00.000", DGA)])
    ingestor = BindLogIngestor(bind_config.db_path, log_file, on_blocklist_change=flaky, clock=clock)
    with caplog.at_level(logging.ERROR, logger="dnscore.bind.logs"):
        ingestor.poll(bconn)
    assert any("rndc: connection refused" in r.getMessage() or r.exc_info for r in caplog.records)
    clock.now += 5
    ingestor.poll(bconn)
    clock.now += 30
    ingestor.poll(bconn)
    assert attempts == [1000.0, 1035.0]


# ---------- the background thread ----------

def wait_until(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_worker_starts_ingests_and_stops(bconn, bind_config):
    write(bind_config.bind.log_file, lines_of(BIND_920))
    ingestor = BindLogIngestor(bind_config.db_path, bind_config.bind.log_file, interval=0.05)
    ingestor.start()
    try:
        assert ingestor.running
        ingestor.start()  # a second start is a no-op
        assert wait_until(lambda: bconn.execute("SELECT COUNT(*) FROM query_log").fetchone()[0] == 17)
    finally:
        ingestor.stop()
    assert not ingestor.running


def test_worker_survives_errors_and_throttles_stack_traces(bind_config, monkeypatch, caplog):
    calls = []

    def broken(self, conn):
        calls.append(1)
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(BindLogIngestor, "poll", broken)
    ingestor = BindLogIngestor(bind_config.db_path, bind_config.bind.log_file, interval=0.01)
    with caplog.at_level(logging.ERROR, logger="dnscore.bind.logs"):
        ingestor.start()
        try:
            assert wait_until(lambda: len(calls) >= 10)
            assert ingestor.running
        finally:
            ingestor.stop()
    assert len([r for r in caplog.records if r.exc_info]) == 1


# ---------- wiring in the web app ----------

def test_bind_mode_app_runs_the_log_ingestor(bind_config):
    app = web.create_app(replace(bind_config, background_jobs=True))
    state = app.extensions["sentinel"]
    try:
        assert isinstance(state.ingestor, BindLogIngestor)
        assert state.ingestor.running
    finally:
        state.ingestor.stop()
        state.maintenance.stop()


@pytest.mark.parametrize("mode, jobs", [("demo", True), ("bind", False)])
def test_no_ingestor_in_demo_mode_or_without_background_jobs(bind_config, mode, jobs):
    app = web.create_app(replace(bind_config, mode=mode, background_jobs=jobs))
    state = app.extensions["sentinel"]
    try:
        assert state.ingestor is None
    finally:
        for worker in (state.simulator, state.maintenance):
            if worker is not None:
                worker.stop()


def fake_bind_sync(calls: list, error: Exception | None = None) -> type:
    class FakeBindSync:
        def __init__(self, layout) -> None:
            self.layout = layout

        def publish_rpz(self, conn, cfg, *, now, feeds=True):
            calls.append((self.layout, cfg, now, conn.execute("SELECT 1").fetchone()[0], feeds))
            if error is not None:
                raise error
            return 1

    return FakeBindSync


def test_rpz_publisher_republishes_through_bind_sync(bind_config, bconn, monkeypatch):
    calls = []
    monkeypatch.setattr(web, "BindSync", fake_bind_sync(calls))
    web._rpz_publisher(bind_config)()
    assert len(calls) == 1
    layout, cfg, now, probe, feeds = calls[0]
    assert (layout, cfg, probe) == (bind_config.bind, bind_config, 1)
    assert abs(now - time.time()) < 60
    assert feeds is False  # ML detections rewrite only the small rules zone, never the large feeds zone


def test_rpz_publisher_failures_reach_the_ingestor_for_a_retry(bind_config, bconn, monkeypatch):
    calls = []
    monkeypatch.setattr(web, "BindSync", fake_bind_sync(calls, RuntimeError("checkzone failed")))
    with pytest.raises(RuntimeError, match="checkzone failed"):
        web._rpz_publisher(bind_config)()
    assert len(calls) == 1

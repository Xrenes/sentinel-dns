"""Sentinel's health checks leave from PROBE_SOURCE, so the log ingestor never counts them as traffic;
Query Tester lookups are real lookups and say BLOCKED when the firewall answered."""
import errno

import dns.flags
import dns.message
import dns.rcode
import pytest

from dnscore.bind import client
from dnscore.repositories import policies
from dnscore.services import resolver


@pytest.mark.parametrize(("server", "expected"), [
    ("127.0.0.1", client.PROBE_SOURCE),
    ("127.0.0.53", client.PROBE_SOURCE),
    ("192.168.56.10", None),  # named on another machine: the system picks the address
    ("::1", None),
    ("ns1.lab.local", None),
])
def test_source_for(server, expected):
    assert client.source_for(server) == expected


def fake_udp(calls, *, truncated=False, fail_with_source=None):
    def udp(query, server, port=53, timeout=None, source=None):
        calls.append(("udp", server, port, source))
        if source is not None and fail_with_source is not None:
            raise OSError(fail_with_source, "cannot assign requested address")
        response = dns.message.make_response(query)
        if truncated:
            response.flags |= dns.flags.TC
        return response
    return udp


def test_exchange_asks_from_sentinels_own_address(monkeypatch):
    calls = []
    monkeypatch.setattr(client.dns.query, "udp", fake_udp(calls))
    client.exchange(dns.message.make_query("lab.local", "SOA"), "127.0.0.1", port=5391, timeout=1)
    assert calls == [("udp", "127.0.0.1", 5391, client.PROBE_SOURCE)]


def test_truncated_answer_is_retried_over_tcp_from_the_same_address(monkeypatch):
    calls = []
    monkeypatch.setattr(client.dns.query, "udp", fake_udp(calls, truncated=True))
    monkeypatch.setattr(client.dns.query, "tcp", lambda query, server, port=53, timeout=None, source=None:
                        calls.append(("tcp", server, port, source)) or dns.message.make_response(query))
    client.exchange(dns.message.make_query("lab.local", "DNSKEY"), "127.0.0.1", timeout=1)
    assert [call[0] for call in calls] == ["udp", "tcp"] and calls[1][3] == client.PROBE_SOURCE


def test_missing_probe_address_falls_back_to_the_default(monkeypatch):
    calls = []
    monkeypatch.setattr(client.dns.query, "udp", fake_udp(calls, fail_with_source=errno.EADDRNOTAVAIL))
    client.exchange(dns.message.make_query("lab.local", "SOA"), "127.0.0.1", timeout=1)
    assert [call[3] for call in calls] == [client.PROBE_SOURCE, None]


def test_other_network_errors_are_not_hidden(monkeypatch):
    def refused(query, server, port=53, timeout=None, source=None):
        raise ConnectionRefusedError(errno.ECONNREFUSED, "connection refused")

    monkeypatch.setattr(client.dns.query, "udp", refused)
    with pytest.raises(ConnectionRefusedError):
        client.exchange(dns.message.make_query("lab.local", "SOA"), "127.0.0.1", timeout=1)


def test_query_tester_keeps_the_normal_address_so_bind_logs_it_once(monkeypatch):
    calls = []
    monkeypatch.setattr(client.dns.query, "udp", fake_udp(calls))
    resolver.udp_transport(dns.message.make_query("www.lab.local", "A"), "127.0.0.1", 2.0)
    assert calls == [("udp", "127.0.0.1", 53, None)]


def nxdomain(query, server, timeout):
    response = dns.message.make_response(query)
    response.set_rcode(dns.rcode.NXDOMAIN)
    return response


def run_bind_query(conn, domain):
    request = resolver.parse_request(domain, "A", client_ip="127.0.0.1", now=1_000)
    return resolver.run_query(conn, request, mode="bind", upstream="1.1.1.1", timeout=1, transport=nxdomain,
                              log=False)


def test_bind_query_tester_says_blocked_when_the_firewall_answered(conn):
    policies.seed_blocklist(conn, {"phishing": ["bad-bank.example"]})
    result = run_bind_query(conn, "login.bad-bank.example")
    assert (result["status"], result["rcode"], result["policy"]["action"]) == ("blocked", "NXDOMAIN", "blocked")
    assert result["policy"]["enforced"] is True and result["served_by"] == "bind"


def test_bind_query_tester_keeps_nxdomain_for_names_that_do_not_exist(conn):
    result = run_bind_query(conn, "no-such-name.example")
    assert (result["status"], result["policy"]["action"]) == ("nxdomain", "allowed")

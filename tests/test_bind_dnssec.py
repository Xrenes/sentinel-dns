"""Live DNSSEC state read from named (bind mode): keys, signature window and the DS record for the parent."""
import base64
import calendar
import time

import dns.dnssec
import dns.exception
import dns.message
import dns.rdata
import dns.rdatatype
import dns.rrset

from dnscore.bind import dnssec
from dnscore.config import BindLayout

KEY_A = base64.b64encode(bytes(range(64))).decode()
KEY_B = base64.b64encode(bytes(range(64, 128))).decode()
SIGNATURE = base64.b64encode(bytes(64)).decode()


def epoch(stamp: str) -> int:
    return calendar.timegm(time.strptime(stamp, "%Y%m%d%H%M%S"))


def responder(signed: bool = True):
    keys = dns.rrset.from_text("lab.local.", 3600, "IN", "DNSKEY", f"257 3 13 {KEY_A}", f"256 3 13 {KEY_B}")
    soa = dns.rrset.from_text("lab.local.", 3600, "IN", "SOA",
                              "ns1.lab.local. hostmaster.lab.local. 2026102501 3600 900 1209600 300")
    rrsig = dns.rrset.from_text("lab.local.", 3600, "IN", "RRSIG",
                                f"SOA 13 2 3600 20261108000000 20261025000000 12345 lab.local. {SIGNATURE}")
    asked = []

    def exchange(query, server, port, timeout):
        asked.append((query.question[0].rdtype, server, port))
        response = dns.message.make_response(query)
        if query.question[0].rdtype == dns.rdatatype.DNSKEY and signed:
            response.answer.append(keys)
        if query.question[0].rdtype == dns.rdatatype.SOA:
            response.answer.append(soa)
            if signed:
                response.answer.append(rrsig)
        return response

    return exchange, asked


def test_signed_zone_reports_keys_window_and_ds():
    exchange, asked = responder()
    state = dnssec.read_state(BindLayout(port=5391), "lab.local", exchange=exchange)
    ksk = dns.rdata.from_text("IN", "DNSKEY", f"257 3 13 {KEY_A}")
    zsk = dns.rdata.from_text("IN", "DNSKEY", f"256 3 13 {KEY_B}")
    assert state["enabled"] is True and state["simulated"] is False
    assert state["algorithm"] == "ECDSAP256SHA256" and state["algorithm_id"] == 13
    assert state["ksk_tag"] == dns.dnssec.key_id(ksk) and state["zsk_tag"] == dns.dnssec.key_id(zsk)
    assert state["signed_at"] == epoch("20261025000000") and state["expires_at"] == epoch("20261108000000")
    assert state["ds_record"].startswith(f"lab.local. 3600 IN DS {dns.dnssec.key_id(ksk)} 13 2 ")
    assert {(server, port) for _, server, port in asked} == {("127.0.0.1", 5391)}


def test_unsigned_zone_is_reported_as_unsigned():
    exchange, _ = responder(signed=False)
    assert dnssec.read_state(BindLayout(), "lab.local", exchange=exchange)["enabled"] is False


def test_unreachable_named_is_unknown_not_unsigned():
    def silent(query, server, port, timeout):
        raise dns.exception.Timeout()

    state = dnssec.read_state(BindLayout(), "lab.local", exchange=silent)
    assert state["enabled"] is None and "did not answer" in state["error"]


def test_state_is_cached_briefly():
    dnssec.reset_cache()
    exchange, asked = responder()
    first = dnssec.cached_state(BindLayout(), "lab.local", now=100.0, exchange=exchange)
    assert dnssec.cached_state(BindLayout(), "lab.local", now=110.0, exchange=exchange) == first
    assert len(asked) == 2
    dnssec.cached_state(BindLayout(), "lab.local", now=100.0 + dnssec.CACHE_SECONDS + 1, exchange=exchange)
    assert len(asked) == 4
    dnssec.reset_cache()


def test_a_single_combined_key_signs_both_roles():
    key = dns.rrset.from_text("lab.local.", 3600, "IN", "DNSKEY", f"257 3 13 {KEY_A}")
    exchange, _ = responder()

    def one_key(query, server, port, timeout):
        response = exchange(query, server, port, timeout)
        if query.question[0].rdtype == dns.rdatatype.DNSKEY:
            response.answer = [key]
        return response

    state = dnssec.read_state(BindLayout(), "lab.local", exchange=one_key)
    assert state["ksk_tag"] == state["zsk_tag"]

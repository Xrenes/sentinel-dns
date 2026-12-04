"""Query tester: resolves a name the way a client would, and explains the outcome."""
from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.reversename

from ..catalog import QUERY_TYPES, SOURCE_LABELS, category_view
from ..config import BindLayout
from ..policy import Decision, evaluate, is_local
from ..privacy import anonymize_ip
from ..repositories import policies, querylog, records, settings
from ..errors import ValidationError
from ..validators import normalize_domain, validate_choice, validate_ip
from ..zonefile import ZoneMeta, soa_rdata

Transport = Callable[[dns.message.Message, str, float], dns.message.Message]
LOGGED_RCODES = frozenset({"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"})


def udp_transport(query: dns.message.Message, server: str, timeout: float) -> dns.message.Message:
    response = dns.query.udp(query, server, timeout=timeout)
    if response.flags & dns.flags.TC:  # truncated: retry over TCP
        return dns.query.tcp(query, server, timeout=timeout)
    return response


@dataclass(frozen=True)
class QueryRequest:
    domain: str
    qtype: str
    client_ip: str
    now: int


def _looks_like_address(text: str) -> bool:
    return ":" in text or re.fullmatch(r"[0-9.]+", text) is not None


def _reverse_lookup_name(text: str) -> str:
    address = validate_ip(text, field="domain")  # rejects scoped/malformed addresses with a 422
    try:
        return dns.reversename.from_address(address).to_text(omit_final_dot=True)
    except dns.exception.DNSException:
        raise ValidationError(f"'{address}' cannot be turned into a reverse-lookup name", "domain") from None


def parse_request(raw_domain: object, raw_type: object, *, client_ip: str, now: int) -> QueryRequest:
    choices = [t.lower() for t in QUERY_TYPES]
    qtype = validate_choice(raw_type or "A", choices, "type", "Record type").upper()
    text = raw_domain.strip() if isinstance(raw_domain, str) else ""
    if qtype == "PTR" and _looks_like_address(text):
        domain = _reverse_lookup_name(text)
    else:
        domain = normalize_domain(text)
    return QueryRequest(domain=domain, qtype=qtype, client_ip=client_ip, now=now)


def _no_dnssec() -> dict:
    return {"ad": False, "signed": False, "rrsig": False}


def _blocked_outcome() -> dict:
    return {
        "status": "blocked", "rcode": "NXDOMAIN", "answers": [], "served_by": "rpz",
        "server": "Response Policy Zone", "authoritative": False, "dnssec": _no_dnssec(),
    }


def _format_value(row: dict) -> str:
    if row["type"] == "MX":
        return f"{row['priority']} {row['value']}"
    if row["type"] == "TXT":
        return '"' + row["value"].replace('"', '\\"') + '"'
    return row["value"]


def _answer(owner: str, row: dict) -> dict:
    return {"name": f"{owner}.", "type": row["type"], "ttl": row["ttl"], "value": _format_value(row)}


def _local_answers(conn: sqlite3.Connection, zone: str, name: str, request: QueryRequest) -> list[dict]:
    rows = records.lookup(conn, zone, name, request.qtype)
    if rows or request.qtype == "CNAME":
        return [_answer(request.domain, row) for row in rows]
    alias = records.lookup(conn, zone, name, "CNAME")
    if not alias:
        return []
    target = alias[0]["value"].rstrip(".")
    chased = []
    if target.endswith("." + zone):  # follow the alias one step inside the zone
        target_name = target[: -len(zone) - 1]
        chased = [_answer(target, row) for row in records.lookup(conn, zone, target_name, request.qtype)]
    return [_answer(request.domain, alias[0]), *chased]


def _local_outcome(conn: sqlite3.Connection, request: QueryRequest, zones: tuple[str, ...]) -> dict:
    zone = max((z for z in zones if is_local(request.domain, (z,))), key=len)
    name = "@" if request.domain == zone else request.domain[: -len(zone) - 1]
    zone_row = records.require_zone(conn, zone)
    forward_zone = next((z for z in zones if not z.endswith(".arpa")), zone)
    if request.qtype == "SOA" and name == "@":
        soa = soa_rdata(ZoneMeta.for_zone(zone, zone_row["serial"], forward_zone))
        answers = [{"name": f"{zone}.", "type": "SOA", "ttl": 3600, "value": soa}]
    else:
        answers = _local_answers(conn, zone, name, request)
    exists = bool(answers) or name == "@" or records.name_exists(conn, zone, name)
    signed = bool(zone_row["dnssec_enabled"])
    return {
        "status": "resolved" if answers else ("nodata" if exists else "nxdomain"),
        "rcode": "NOERROR" if exists else "NXDOMAIN",
        "answers": answers,
        "served_by": "local-zone",
        "server": f"{zone} (authoritative)",
        "authoritative": True,
        "dnssec": {"ad": False, "signed": signed, "rrsig": signed},
    }


def _upstream_outcome(request: QueryRequest, server: str, timeout: float, transport: Transport) -> dict:
    base = {"served_by": "upstream", "server": server, "authoritative": False}
    try:
        query = dns.message.make_query(request.domain, request.qtype, want_dnssec=True)
        query.flags |= dns.flags.AD
        response = transport(query, server, timeout)
    except dns.exception.Timeout:
        return {**base, "status": "timeout", "rcode": "TIMEOUT", "answers": [], "dnssec": _no_dnssec(),
                "error": f"No response from {server} within {timeout:g}s"}
    except (OSError, dns.exception.DNSException) as exc:
        return {**base, "status": "error", "rcode": "ERROR", "answers": [], "dnssec": _no_dnssec(),
                "error": f"Upstream query failed ({exc.__class__.__name__})"}
    rcode = dns.rcode.to_text(response.rcode())
    rrsets = list(response.answer)
    answers = [
        {"name": rrset.name.to_text(), "type": dns.rdatatype.to_text(rrset.rdtype),
         "ttl": rrset.ttl, "value": rdata.to_text()}
        for rrset in rrsets if rrset.rdtype != dns.rdatatype.RRSIG
        for rdata in rrset
    ]
    rrsig = any(rrset.rdtype == dns.rdatatype.RRSIG for rrset in rrsets)
    status = {"NOERROR": "resolved" if answers else "nodata", "NXDOMAIN": "nxdomain"}.get(rcode, "error")
    return {**base, "status": status, "rcode": rcode, "answers": answers,
            "dnssec": {"ad": bool(response.flags & dns.flags.AD), "signed": rrsig, "rrsig": rrsig}}


def _policy_view(decision: Decision) -> dict:
    return {
        "action": decision.action,
        "matched": decision.matched,
        "source": decision.source,
        "source_label": SOURCE_LABELS.get(decision.source or "", ""),
        "severity": decision.severity,
        "category": category_view(decision.category) if decision.category else None,
        "confidence": decision.confidence,
    }


def _log(conn: sqlite3.Connection, request: QueryRequest, decision: Decision, outcome: dict, elapsed: float) -> None:
    client = anonymize_ip(request.client_ip) if settings.get(conn, "anonymize_clients") else request.client_ip
    rcode = outcome["rcode"] if outcome["rcode"] in LOGGED_RCODES else "SERVFAIL"
    querylog.insert_rows(conn, [(
        request.now, client, request.domain, request.qtype, decision.action, rcode, 0, elapsed,
        decision.category, decision.source, decision.severity, decision.confidence,
    )])


def _bind_outcome(request: QueryRequest, layout: BindLayout, timeout: float, transport: Transport) -> dict:
    """bind mode: named answers for real (local zones, RPZ firewall, cache and forwarders included).

    The query leaves from the server's normal address, so BIND's log records it and the dashboard counts it
    once, as the server's own lookup (Sentinel stores no row itself in bind mode)."""
    send = transport if layout.port == 53 else partial(_port_transport, port=layout.port)
    server = layout.server if layout.port == 53 else f"{layout.server}#{layout.port}"
    return {**_upstream_outcome(request, layout.server, timeout, send), "served_by": "bind", "server": server}


def _port_transport(query: dns.message.Message, server: str, timeout: float, *, port: int) -> dns.message.Message:
    response = dns.query.udp(query, server, port=port, timeout=timeout)
    if response.flags & dns.flags.TC:  # truncated: retry over TCP
        return dns.query.tcp(query, server, port=port, timeout=timeout)
    return response


def _enforced(mode: str, decision: Decision) -> bool:
    """bind mode: only rules and feed lists are in BIND's response-policy zones."""
    return mode == "demo" or decision.source in ("policy", "feed")


def run_query(conn: sqlite3.Connection, request: QueryRequest, *, mode: str, upstream: str,
              timeout: float, transport: Transport = udp_transport, log: bool = True,
              bind: BindLayout = BindLayout()) -> dict:
    snapshot = policies.load_snapshot(conn)
    started = time.perf_counter()
    decision = evaluate(snapshot, request.domain)
    if mode == "bind":
        outcome = _bind_outcome(request, bind, timeout, transport)
    elif decision.blocked:
        outcome = _blocked_outcome()
    elif is_local(request.domain, snapshot.local_zones):
        outcome = _local_outcome(conn, request, snapshot.local_zones)
    else:
        outcome = _upstream_outcome(request, upstream, timeout, transport)
    elapsed = round((time.perf_counter() - started) * 1000, 2)
    enforced = _enforced(mode, decision)
    if mode == "bind" and decision.blocked and enforced and outcome["rcode"] == "NXDOMAIN":
        outcome = {**outcome, "status": "blocked"}  # named's NXDOMAIN is the firewall's answer: say so
    if log:
        _log(conn, request, decision, outcome, elapsed)
    return {
        **outcome,
        "domain": request.domain,
        "type": request.qtype,
        "response_ms": elapsed,
        "policy": {**_policy_view(decision), "enforced": enforced},
    }


def lookup_addresses(conn: sqlite3.Connection, domain: object, *, upstream: str, timeout: float,
                     transport: Transport = udp_transport) -> dict:
    """A name's real IPv4/IPv6 addresses plus Sentinel's verdict, for the details window.

    Asks the upstream server directly (not through the firewall), so a blocked name still shows where it points.
    """
    name = normalize_domain(domain if isinstance(domain, str) else "")
    snapshot = policies.load_snapshot(conn)
    local = is_local(name, snapshot.local_zones)
    addresses: list[dict] = []
    errors: list[str] = []
    for qtype in ("A", "AAAA"):
        request = QueryRequest(domain=name, qtype=qtype, client_ip="", now=0)
        outcome = (_local_outcome(conn, request, snapshot.local_zones) if local
                   else _upstream_outcome(request, upstream, timeout, transport))
        if outcome.get("error"):
            errors.append(outcome["error"])
        addresses += [{"type": a["type"], "value": a["value"], "ttl": a["ttl"]}
                      for a in outcome["answers"] if a["type"] in ("A", "AAAA")]
    return {
        "domain": name,
        "server": "Local zone" if local else upstream,
        "addresses": addresses,
        "error": errors[0] if errors and not addresses else None,
        "policy": _policy_view(evaluate(snapshot, name)),
    }

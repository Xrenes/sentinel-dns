"""Live DNSSEC facts for a zone, read from named over DNS (bind mode): keys, signature window and DS record.

Asking named itself (DNSKEY and SOA with the DO bit) works on every BIND version and needs no access to
the key files or rndc output formats.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype

from ..config import BindLayout

Exchange = Callable[[dns.message.Message, str, int, float], dns.message.Message]
TIMEOUT = 2.0
CACHE_SECONDS = 30
DS_TTL = 3600
SEP_FLAG = 0x0001  # DNSKEY "secure entry point": the key-signing key

_cache: dict[tuple[str, int, str], tuple[float, dict]] = {}
_lock = threading.Lock()


def udp_exchange(query: dns.message.Message, server: str, port: int, timeout: float) -> dns.message.Message:
    response = dns.query.udp(query, server, port=port, timeout=timeout)
    if response.flags & dns.flags.TC:  # truncated: retry over TCP
        return dns.query.tcp(query, server, port=port, timeout=timeout)
    return response


def _records(response: dns.message.Message, rdtype: dns.rdatatype.RdataType) -> list:
    return [rdata for rrset in response.answer if rrset.rdtype == rdtype for rdata in rrset]


def _ask(layout: BindLayout, zone: dns.name.Name, rdtype: str, exchange: Exchange) -> dns.message.Message:
    return exchange(dns.message.make_query(zone, rdtype, want_dnssec=True), layout.server, layout.port, TIMEOUT)


def read_state(layout: BindLayout, zone: str, *, exchange: Exchange = udp_exchange) -> dict:
    """DNSSEC view of `zone` as named serves it. enabled: True signed, False unsigned, None unreachable."""
    name = dns.name.from_text(zone)
    try:
        keys = _records(_ask(layout, name, "DNSKEY", exchange), dns.rdatatype.DNSKEY)
        signatures = _records(_ask(layout, name, "SOA", exchange), dns.rdatatype.RRSIG)
    except (dns.exception.DNSException, OSError):
        return {"enabled": None, "simulated": False,
                "error": f"BIND did not answer on {layout.server}:{layout.port}"}
    ksk = next((key for key in keys if key.flags & SEP_FLAG), None)
    zsk = next((key for key in keys if not key.flags & SEP_FLAG), ksk)  # a combined key signs both roles
    signature = next((sig for sig in signatures if sig.type_covered == dns.rdatatype.SOA), None)
    if ksk is None or signature is None:
        return {"enabled": False, "simulated": False}
    ds = dns.dnssec.make_ds(name, ksk, "SHA256")
    return {
        "enabled": True,
        "simulated": False,
        "algorithm": dns.dnssec.Algorithm(ksk.algorithm).name,
        "algorithm_id": int(ksk.algorithm),
        "ksk_tag": dns.dnssec.key_id(ksk),
        "zsk_tag": dns.dnssec.key_id(zsk),
        "signed_at": int(signature.inception),
        "expires_at": int(signature.expiration),
        "ds_record": f"{name.to_text()} {DS_TTL} IN DS {ds.to_text()}",
    }


def cached_state(layout: BindLayout, zone: str, *, now: float | None = None,
                 exchange: Exchange = udp_exchange) -> dict:
    """read_state, reused for CACHE_SECONDS so dashboard polling does not query named every few seconds."""
    key = (layout.server, layout.port, zone)
    current = time.monotonic() if now is None else now
    with _lock:
        hit = _cache.get(key)
        if hit is not None and current - hit[0] < CACHE_SECONDS:
            return hit[1]
    state = read_state(layout, zone, exchange=exchange)
    with _lock:
        _cache[key] = (current, state)
    return state


def reset_cache() -> None:
    with _lock:
        _cache.clear()

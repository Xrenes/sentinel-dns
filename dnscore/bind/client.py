"""Sentinel's health checks to named: the status probe and the DNSSEC panel.

BIND logs every query, and the log ingestor turns the log into the dashboard's traffic. The health checks
therefore leave from a dedicated loopback address (PROBE_SOURCE) that the ingestor skips; without it a
dashboard left open would add a `lab.local SOA` query every 10 s and DNSKEY/SOA queries every 30 s to the
traffic, the top domains and the top clients. (The Query Tester is a real lookup someone asked for: it keeps
the normal address and is counted once, as the server's own query.)
"""
from __future__ import annotations

import errno
import ipaddress

import dns.flags
import dns.message
import dns.query

PROBE_SOURCE = "127.0.53.53"  # Linux answers on all of 127.0.0.0/8; named listens on any address
_UNAVAILABLE = {errno.EADDRNOTAVAIL, getattr(errno, "WSAEADDRNOTAVAIL", errno.EADDRNOTAVAIL)}


def source_for(server: str) -> str | None:
    """PROBE_SOURCE when named is on this machine (IPv4 loopback), else the system's choice."""
    try:
        address = ipaddress.ip_address(server)
    except ValueError:
        return None
    return PROBE_SOURCE if address.version == 4 and address.is_loopback else None


def exchange(query: dns.message.Message, server: str, *, port: int = 53, timeout: float) -> dns.message.Message:
    """Ask named over UDP from Sentinel's own address; retry over TCP when the answer is truncated."""
    source = source_for(server)
    try:
        response = dns.query.udp(query, server, port=port, timeout=timeout, source=source)
    except OSError as error:  # a loopback without 127.0.53.53 (not Linux): ask from the default address
        if source is None or error.errno not in _UNAVAILABLE:
            raise
        source = None
        response = dns.query.udp(query, server, port=port, timeout=timeout)
    if response.flags & dns.flags.TC:
        return dns.query.tcp(query, server, port=port, timeout=timeout, source=source)
    return response

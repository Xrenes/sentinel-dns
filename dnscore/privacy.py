"""Privacy helpers for query logging (client IP anonymisation)."""
from __future__ import annotations

import ipaddress


def anonymize_ip(value: str) -> str:
    """Zero the host part: IPv4 keeps the /24, IPv6 keeps the /48."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "0.0.0.0"
    prefix = 24 if address.version == 4 else 48
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False).network_address)

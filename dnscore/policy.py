"""Pure policy evaluation: decides whether a query is allowed or blocked, and why.

Precedence: local zones > device allow > device block > allow rules > block rules > threat feeds.
A device rule blocks (or allows) a name for one client or subnet only. A device block on EVERYTHING ('*')
cuts that device off the Internet, except for the names its own allow rules let through.
With protection switched off (the dashboard's master switch) nothing is blocked at all.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field

from .catalog import get_category


@dataclass(frozen=True)
class Decision:
    action: str  # "allowed" | "blocked"
    category: str | None = None
    source: str | None = None  # "feed" | "policy"
    severity: str | None = None
    confidence: float | None = None
    matched: str | None = None

    @property
    def blocked(self) -> bool:
        return self.action == "blocked"


@dataclass(frozen=True)
class PolicySnapshot:
    enabled: frozenset[str]
    blocklist: Mapping[str, str]
    block_rules: Mapping[str, str]
    allow_rules: frozenset[str]
    local_zones: tuple[str, ...]
    device_rules: Mapping[str, Mapping[str, str]] = field(default_factory=dict)  # client CIDR -> {domain: category}
    device_allow: Mapping[str, frozenset[str]] = field(default_factory=dict)  # client CIDR -> allowed domains
    protection: bool = True  # the master switch: False = block nothing


EVERYTHING = "*"  # a device rule for this "domain" matches every name
PROTECTION_OFF = "protection-off"  # Decision.matched when the master switch let a name through


def candidate_names(domain: str) -> tuple[str, ...]:
    """The name itself plus each parent domain, stopping before the bare TLD."""
    labels = domain.lower().rstrip(".").split(".")
    return tuple(".".join(labels[i:]) for i in range(max(len(labels) - 1, 1)))


def is_local(domain: str, zones: tuple[str, ...]) -> bool:
    name = domain.lower().rstrip(".")
    return any(name == zone or name.endswith("." + zone) for zone in zones)


def _first_match(names: tuple[str, ...], table: Collection[str]) -> str | None:
    return next((name for name in names if name in table), None)


def _networks(snapshot: PolicySnapshot, client: str | None) -> list[str]:
    """The device-rule networks (CIDRs) this client belongs to."""
    if not client or not (snapshot.device_rules or snapshot.device_allow):
        return []
    try:
        address = ipaddress.ip_address(client)
    except ValueError:  # e.g. an anonymised address
        return []
    return [net for net in {*snapshot.device_rules, *snapshot.device_allow} if address in ipaddress.ip_network(net)]


def _device_allowed(snapshot: PolicySnapshot, names: tuple[str, ...], networks: list[str]) -> str | None:
    return next((m for net in networks if (m := _first_match(names, snapshot.device_allow.get(net, ())))), None)


def _device_rule(snapshot: PolicySnapshot, names: tuple[str, ...], networks: list[str]) -> tuple[str, str] | None:
    """(matched name, category) of the first device block rule covering this client and name."""
    for network in networks:
        rules = snapshot.device_rules.get(network, {})
        matched = _first_match(names, rules) or (EVERYTHING if EVERYTHING in rules else None)
        if matched:
            return matched, rules[matched]
    return None


def evaluate(snapshot: PolicySnapshot, domain: str, client: str | None = None) -> Decision:
    if is_local(domain, snapshot.local_zones):
        return Decision("allowed", matched="local-zone")
    if not snapshot.protection:
        return Decision("allowed", matched=PROTECTION_OFF)
    names = candidate_names(domain)

    networks = _networks(snapshot, client)
    device_allowed = _device_allowed(snapshot, names, networks)
    if device_allowed:
        return Decision("allowed", source="policy", matched=device_allowed)
    device = _device_rule(snapshot, names, networks)
    if device:
        matched, category = device
        return Decision("blocked", category, "policy", get_category(category).severity,
                        matched=matched)

    allowed = _first_match(names, snapshot.allow_rules)
    if allowed:
        return Decision("allowed", source="policy", matched=allowed)

    rule = _first_match(names, snapshot.block_rules)
    if rule:
        category = snapshot.block_rules[rule]
        return Decision("blocked", category, "policy", get_category(category).severity,
                        matched=rule)

    listed = next(
        (n for n in names if n in snapshot.blocklist and snapshot.blocklist[n] in snapshot.enabled),
        None,
    )
    if listed:
        category = snapshot.blocklist[listed]
        return Decision("blocked", category, "feed", get_category(category).severity,
                        matched=listed)
    return Decision("allowed")

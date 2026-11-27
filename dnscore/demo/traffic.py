"""Synthetic DNS traffic: daily rhythm, clients, domains, latency and real policy decisions."""
from __future__ import annotations

import itertools
import math
import random
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime

from ..policy import Decision, PolicySnapshot, evaluate
from ..privacy import anonymize_ip
from . import pools

QTYPE_WEIGHTS = (
    ("A", 52), ("AAAA", 24), ("HTTPS", 10), ("TXT", 3), ("MX", 2),
    ("CNAME", 2), ("NS", 1), ("SOA", 1), ("SRV", 2),
)
PTR_SHARE = 0.03
CACHE_HIT_RATE = 0.88
DGA_CONSONANTS = "bcdfghjklmnpqrstvwxyz"
DGA_TLDS = ("biz", "info", "top", "xyz", "online", "click")
MEMO_LIMIT = 5000


@dataclass(frozen=True, slots=True)
class QueryEvent:
    ts: int
    client_ip: str
    domain: str
    qtype: str
    action: str
    rcode: str
    cached: bool
    response_ms: float
    category: str | None = None
    source: str | None = None
    severity: str | None = None
    confidence: float | None = None

    def as_row(self) -> tuple:
        return (
            self.ts, self.client_ip, self.domain, self.qtype, self.action, self.rcode,
            int(self.cached), round(self.response_ms, 3), self.category, self.source,
            self.severity, self.confidence,
        )


def _bump(hour: float, center: float, width: float) -> float:
    distance = abs(hour - center)
    distance = min(distance, 24 - distance)  # wrap around midnight
    return math.exp(-((distance / width) ** 2))


def _raw_diurnal(hour: float) -> float:
    return 0.15 + 1.1 * _bump(hour, 11, 3.2) + 0.5 * _bump(hour, 15.5, 2.5) + 1.3 * _bump(hour, 20.5, 3.0)


_NORMALIZER = sum(_raw_diurnal(minute / 60) for minute in range(1440)) / 1440


def diurnal_factor(hour: float) -> float:
    """Relative traffic at a local hour; averages to 1.0 over a day."""
    return _raw_diurnal(hour) / _NORMALIZER


def day_factor(ts: int) -> float:
    day = datetime.fromtimestamp(ts)
    weekend = {4: 0.78, 5: 0.86}.get(day.weekday(), 1.0)  # Friday / Saturday
    jitter = 0.92 + 0.16 * ((day.toordinal() * 7919) % 101) / 100
    return weekend * jitter


def expected_per_minute(ts: int, daily_total: int) -> float:
    local = datetime.fromtimestamp(ts)
    hour = local.hour + local.minute / 60
    return daily_total / 1440 * diurnal_factor(hour) * day_factor(ts)


def poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:
        return max(0, round(rng.gauss(lam, math.sqrt(lam))))
    limit, count, product = math.exp(-lam), 0, 1.0
    while True:
        product *= rng.random()
        if product <= limit:
            return count
        count += 1


def generate_dga(rng: random.Random) -> str:
    """A random-looking domain like those produced by malware domain-generation algorithms."""
    length = rng.randint(12, 16)
    digit_positions = set(rng.sample(range(length), rng.randint(3, 5)))
    chars = (
        rng.choice("0123456789") if index in digit_positions else rng.choice(DGA_CONSONANTS)
        for index in range(length)
    )
    return "".join(chars) + "." + rng.choice(DGA_TLDS)


@dataclass(frozen=True)
class _Pool:
    items: tuple
    cum_weights: tuple[float, ...]

    @classmethod
    def of(cls, pairs: Sequence[tuple]) -> _Pool:
        return cls(tuple(p[0] for p in pairs), tuple(itertools.accumulate(p[1] for p in pairs)))

    def pick(self, rng: random.Random):
        return rng.choices(self.items, cum_weights=self.cum_weights, k=1)[0]


class EventFactory:
    """Builds single query events. Block decisions come from the real policy engine."""

    def __init__(self, rng: random.Random, snapshot: PolicySnapshot, *,
                 anonymize: bool = False, custom_domains: Sequence[str] = ()) -> None:
        self._rng = rng
        self._snapshot = snapshot
        self._anonymize = anonymize
        self._custom = tuple(custom_domains)
        self._decisions: dict[tuple[str, str], Decision] = {}
        forward = next((z for z in snapshot.local_zones if not z.endswith(".arpa")), "lab.local")
        self._reverse_zone = next((z for z in snapshot.local_zones if z.endswith(".arpa")), "")
        self._popular = _Pool.of(pools.POPULAR)
        self._internal = _Pool.of([(f"{host}.{forward}", weight) for host, weight in pools.INTERNAL_HOSTS])
        self._clients = _Pool.of(pools.CLIENTS)
        self._categories = _Pool.of(tuple(pools.CATEGORY_TRAFFIC.items()))
        self._qtypes = _Pool.of(QTYPE_WEIGHTS)

    def make(self, ts: int) -> QueryEvent:
        domain, qtype = self._pick()
        client = self._clients.pick(self._rng)
        decision = self._decide(domain, client)
        if self._anonymize:
            client = anonymize_ip(client)
        rng = self._rng
        if decision.blocked:
            return QueryEvent(ts, client, domain, qtype, "blocked", "NXDOMAIN", False,
                              rng.uniform(0.15, 0.6), decision.category, decision.source,
                              decision.severity, decision.confidence)
        if decision.matched == "local-zone":
            return QueryEvent(ts, client, domain, qtype, "allowed", "NOERROR", False, rng.uniform(0.1, 0.5))
        cached = rng.random() < CACHE_HIT_RATE
        latency = rng.uniform(0.1, 1.4) if cached else min(400.0, rng.lognormvariate(math.log(28), 0.55))
        rcode = "NXDOMAIN" if rng.random() < 0.015 else "NOERROR"
        return QueryEvent(ts, client, domain, qtype, "allowed", rcode, cached, latency)

    def _pick(self) -> tuple[str, str]:
        roll = self._rng.random()
        if roll < PTR_SHARE and self._reverse_zone:
            return f"{self._rng.choice(pools.PTR_HOSTS)}.{self._reverse_zone}", "PTR"
        qtype = self._qtypes.pick(self._rng)
        if roll < 0.70:
            return self._popular.pick(self._rng), qtype
        if roll < 0.76:
            return self._internal.pick(self._rng), qtype
        if roll < 0.975:
            return self._category_domain(), qtype
        if roll < 0.985 and self._custom:
            return self._rng.choice(self._custom), qtype
        return generate_dga(self._rng), qtype

    def _category_domain(self) -> str:
        category = self._categories.pick(self._rng)
        base = self._rng.choice(pools.BLOCKLIST[category])
        if self._rng.random() < 0.3:
            return f"{self._rng.choice(pools.SUBDOMAIN_PREFIXES)}.{base}"
        return base

    def _decide(self, domain: str, client: str) -> Decision:
        key = (domain, client) if self._snapshot.device_rules else (domain, "")
        known = self._decisions.get(key)
        if known is not None:
            return known
        if len(self._decisions) >= MEMO_LIMIT:
            self._decisions.clear()
        decision = evaluate(self._snapshot, domain, client=client)
        self._decisions[key] = decision
        return decision


def generate_events(factory: EventFactory, rng: random.Random, start: int, end: int,
                    daily_total: int) -> Iterator[QueryEvent]:
    """Yield events with timestamps in [start, end), following the daily traffic curve."""
    minute = start - start % 60
    while minute < end:
        count = poisson(rng, expected_per_minute(minute, daily_total))
        for ts in sorted(minute + rng.randrange(60) for _ in range(count)):
            if start <= ts < end:
                yield factory.make(ts)
        minute += 60
